"""Certificate-registry blockchain node.

Each record stores only the SHA-256 hash of a certificate (name, number, recipient, expiry),
signed with the issuing organisation's RSA private key. Two actions exist: 'issue' and 'revoke'.

Design (permissioned network):
  * Only accredited issuers (registered by the node operator with the admin key) can add records.
  * Only the node operator (holder of the admin key) can register accredited issuers. Each node keeps
    its own issuer list, as with Blockcerts: peers are never allowed to add issuers to it.
  * Anyone can mine a block or add a peer: mining only packages records that already passed the checks.
  * Every node independently validates each record it receives (signature, accredited issuer,
    issue/revoke rules) and each chain it adopts (hash links, proof of work, signatures, replayed logic).
  * Consensus: a node adopts the longest *valid* chain offered by a registered peer
    (call /nodes/resolve on a node to pull from its peers). A chain signed by an issuer this node
    has not registered is rejected.
  * Pending records are relayed: a node that accepts a record pushes it to its peers, who validate it
    again and pass it on. Peers reject duplicates, which is what stops the gossip. After mining, a node
    asks its peers to run /nodes/resolve.
"""
import binascii
import hashlib
import hmac
import json
import os
import re
from collections import OrderedDict
from time import time
from uuid import uuid4

import requests
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

MINING_DIFFICULTY = 2          # block proof hash must start with "00"
GENESIS_HASH = '0' * 64
ACTIONS = ('issue', 'revoke')
HASH_RE = re.compile(r'[0-9a-f]{64}')
PEER_RE = re.compile(r'[A-Za-z0-9.-]+:[0-9]{1,5}')   # host:port only
PEER_TIMEOUT = 5               # seconds to wait for another node
DEFAULT_ADMIN_KEY = 'admin'    # demo only; set --admin-key or BLOCKCHAIN_ADMIN_KEY for anything real


class Blockchain:
    def __init__(self, difficulty=MINING_DIFFICULTY):
        self.records = []        # pending (unmined) records
        self.chain = []
        self.nodes = set()       # peer nodes (host:port)
        self.issuers = {}        # accredited issuer public key -> issuer name
        self.difficulty = difficulty
        self.node_id = str(uuid4()).replace('-', '')
        self.create_block(0, GENESIS_HASH)

    # ---------- nodes ----------
    def register_node(self, node):
        """Accepts only 'host:port' (e.g. 127.0.0.1:5002). Raises ValueError otherwise."""
        node = node.strip()
        if not PEER_RE.fullmatch(node) or not 0 < int(node.rsplit(':', 1)[1]) < 65536:
            raise ValueError('Peers must be written as host:port')
        self.nodes.add(node)

    # ---------- blocks ----------
    def create_block(self, nonce, previous_hash):
        block = {'block_number': len(self.chain) + 1,
                 # fixed genesis timestamp so every node starts from the identical genesis block
                 'timestamp': 0 if not self.chain else time(),
                 'records': self.records,
                 'nonce': nonce,
                 'previous_hash': previous_hash}
        self.records = []
        self.chain.append(block)
        return block

    @staticmethod
    def hash(block):
        block_string = json.dumps(block, sort_keys=True).encode('utf8')
        return hashlib.sha256(block_string).hexdigest()

    @staticmethod
    def valid_proof(records, last_hash, nonce, difficulty=MINING_DIFFICULTY):
        guess = (json.dumps(records, sort_keys=True) + str(last_hash) + str(nonce)).encode('utf8')
        return hashlib.sha256(guess).hexdigest()[:difficulty] == '0' * difficulty

    def proof_of_work(self):
        last_hash = self.hash(self.chain[-1])
        nonce = 0
        while not self.valid_proof(self.records, last_hash, nonce, self.difficulty):
            nonce += 1
        return nonce

    def mine_block(self):
        """Mine all pending records into a new block. Raises ValueError if there are none."""
        if not self.records:
            raise ValueError('No pending records. Issue a certificate before mining.')
        nonce = self.proof_of_work()
        return self.create_block(nonce, self.hash(self.chain[-1]))

    # ---------- digital signatures ----------
    @staticmethod
    def signed_message(issuer_public_key, cert_hash, action):
        return json.dumps({'issuer_public_key': issuer_public_key,
                           'cert_hash': cert_hash,
                           'action': action}, sort_keys=True)

    def verify_signature(self, issuer_public_key, signature, cert_hash, action):
        try:
            key = RSA.import_key(binascii.unhexlify(issuer_public_key))
            h = SHA256.new(self.signed_message(issuer_public_key, cert_hash, action).encode('utf8'))
            pkcs1_15.new(key).verify(h, binascii.unhexlify(signature))
            return True
        except (ValueError, TypeError, IndexError):
            return False

    def check_record(self, record, issuers):
        """Return an error message if a record is not acceptable, otherwise None."""
        required = ('issuer_public_key', 'cert_hash', 'action', 'signature')
        if not isinstance(record, dict) or any(k not in record for k in required):
            return 'Record is missing fields'
        if any(not isinstance(record[k], str) for k in required):
            return 'Record fields must be text'
        if record['action'] not in ACTIONS:
            return 'Unknown action'
        if not HASH_RE.fullmatch(record['cert_hash']):
            return 'Invalid certificate hash'
        if record['issuer_public_key'] not in issuers:
            return 'Issuer is not registered'
        if not self.verify_signature(record['issuer_public_key'], record['signature'],
                                     record['cert_hash'], record['action']):
            return 'Invalid signature'
        return None

    # ---------- records ----------
    def find(self, cert_hash, action, pending=False):
        """Return (record, block) for a mined record; (record, None) if only pending."""
        for block in self.chain:
            for r in block['records']:
                if r['cert_hash'] == cert_hash and r['action'] == action:
                    return r, block
        if pending:
            for r in self.records:
                if r['cert_hash'] == cert_hash and r['action'] == action:
                    return r, None
        return None, None

    def submit_record(self, issuer_public_key, cert_hash, action, signature):
        candidate = {'issuer_public_key': issuer_public_key, 'cert_hash': cert_hash,
                     'action': action, 'signature': signature}
        error = self.check_record(candidate, self.issuers)
        if error:
            return False, error

        if action == 'issue':
            if self.find(cert_hash, 'issue', pending=True)[0]:
                return False, 'This certificate is already recorded'
        else:
            original = self.find(cert_hash, 'issue')[0]
            if not original:
                return False, 'Certificate not found on the blockchain'
            if original['issuer_public_key'] != issuer_public_key:
                return False, 'Only the original issuer can revoke a certificate'
            if self.find(cert_hash, 'revoke', pending=True)[0]:
                return False, 'This certificate is already revoked'

        self.records.append(OrderedDict(candidate))
        return True, 'Record will be added to Block ' + str(len(self.chain) + 1)

    def relay_record(self, record):
        """Push a record we just accepted to every peer. Each peer validates it again and, if it is new
        to them, relays it on. A peer that already has it answers 406, so the gossip dies out by itself."""
        data = {k: record[k] for k in ('issuer_public_key', 'cert_hash', 'action', 'signature')}
        for node in list(self.nodes):
            try:
                requests.post('http://' + node + '/records/new', data=data, timeout=PEER_TIMEOUT)
            except requests.RequestException:
                continue

    def notify_peers(self):
        """Tell every peer our chain changed so it pulls it now instead of waiting for a manual refresh."""
        for node in list(self.nodes):
            try:
                requests.get('http://' + node + '/nodes/resolve', timeout=PEER_TIMEOUT)
            except requests.RequestException:
                continue

    # ---------- validation / consensus ----------
    def check_chain(self, chain, issuers=None):
        """Fully validate a chain. Returns (ok, message).

        Checks: genesis block, block numbering, hash links, proof of work, every record's
        fields/issuer/signature, and replays the issue/revoke rules over the whole chain."""
        issuers = self.issuers if issuers is None else issuers
        try:
            if not isinstance(chain, list) or not chain:
                return False, 'Chain is empty'
            genesis = chain[0]
            if (genesis['block_number'] != 1 or genesis['previous_hash'] != GENESIS_HASH
                    or genesis['nonce'] != 0 or genesis['records']):
                return False, 'Invalid genesis block'

            issued, revoked = {}, set()      # replayed state: cert_hash -> issuer, revoked hashes
            for i in range(1, len(chain)):
                block, previous = chain[i], chain[i - 1]
                number = i + 1
                if block['block_number'] != number:
                    return False, 'Block %d: wrong block number' % number
                if block['previous_hash'] != self.hash(previous):
                    return False, 'Block %d: previous hash does not match Block %d' % (number, number - 1)
                if not isinstance(block['records'], list) or not block['records']:
                    return False, 'Block %d: block has no records' % number
                if not self.valid_proof(block['records'], block['previous_hash'], block['nonce'], self.difficulty):
                    return False, 'Block %d: invalid proof of work' % number
                for r in block['records']:
                    error = self.check_record(r, issuers)
                    if error:
                        return False, 'Block %d: %s' % (number, error)
                    h, issuer = r['cert_hash'], r['issuer_public_key']
                    if r['action'] == 'issue':
                        if h in issued:
                            return False, 'Block %d: certificate recorded twice' % number
                        issued[h] = issuer
                    else:
                        if h not in issued:
                            return False, 'Block %d: revokes a certificate that was never issued' % number
                        if issued[h] != issuer:
                            return False, 'Block %d: revoked by someone other than the issuer' % number
                        if h in revoked:
                            return False, 'Block %d: certificate revoked twice' % number
                        revoked.add(h)
        except (KeyError, TypeError, AttributeError):
            return False, 'Chain is malformed'
        return True, 'Blockchain is valid'

    def resolve_conflicts(self):
        """Adopt the longest valid chain held by a registered peer. Returns True if ours was replaced."""
        best_chain, max_length = None, len(self.chain)
        for node in list(self.nodes):
            try:
                response = requests.get('http://' + node + '/chain', timeout=PEER_TIMEOUT)
                if response.status_code != 200:
                    continue
                data = response.json()
                chain = data['chain']
                if len(chain) <= max_length:
                    continue
            except (requests.RequestException, ValueError, KeyError, TypeError):
                continue
            if self.check_chain(chain)[0]:      # judged against OUR issuer list only
                best_chain, max_length = chain, len(chain)
        if not best_chain:
            return False
        self.chain = best_chain
        # pending records that are now in the chain, or revoke a certificate this chain lacks, are dropped
        issued = {r['cert_hash'] for b in self.chain for r in b['records'] if r['action'] == 'issue'}
        self.records = [r for r in self.records
                        if not self.find(r['cert_hash'], r['action'])[0]
                        and (r['action'] == 'issue' or r['cert_hash'] in issued)]
        return True


def create_app(admin_key=None, difficulty=MINING_DIFFICULTY):
    admin_key = admin_key or os.environ.get('BLOCKCHAIN_ADMIN_KEY') or DEFAULT_ADMIN_KEY
    app = Flask(__name__)
    CORS(app)
    chain = Blockchain(difficulty=difficulty)
    app.blockchain = chain
    app.admin_key = admin_key

    def admin_denied():
        supplied = request.headers.get('X-Admin-Key') or request.values.get('admin_key') or ''
        if hmac.compare_digest(supplied.encode('utf8'), admin_key.encode('utf8')):
            return None
        return jsonify({'message': 'Admin key required'}), 401

    @app.route('/')
    def index():
        return render_template('index.html')

    @app.route('/configure')
    def configure():
        return render_template('configure.html')

    @app.route('/records/get', methods=['GET'])
    def get_records():
        return jsonify({'records': chain.records}), 200

    @app.route('/records/new', methods=['POST'])
    def new_record():
        values = request.form
        required = ['issuer_public_key', 'cert_hash', 'action', 'signature']
        if not all(k in values for k in required):
            return jsonify({'message': 'Missing values'}), 400
        record = {k: values[k] for k in required}
        ok, message = chain.submit_record(**record)
        if ok:
            chain.relay_record(record)
        return jsonify({'message': message}), (201 if ok else 406)

    @app.route('/issuers/register', methods=['POST'])
    def register_issuer():
        denied = admin_denied()
        if denied:
            return denied
        name = request.form.get('issuer_name', '').strip()
        key = request.form.get('issuer_public_key', '').strip()
        if not name or not key:
            return jsonify({'message': 'Issuer name and public key are required'}), 400
        try:
            RSA.import_key(binascii.unhexlify(key))
        except (ValueError, TypeError, IndexError):
            return jsonify({'message': 'Invalid public key'}), 400
        chain.issuers[key] = name
        return jsonify({'message': 'Issuer "' + name + '" registered'}), 201

    @app.route('/chain', methods=['GET'])
    def get_chain():
        return jsonify({'chain': chain.chain,
                        'length': len(chain.chain),
                        'issuers': chain.issuers}), 200

    @app.route('/mine', methods=['GET', 'POST'])
    def mine():
        try:
            block = chain.mine_block()
        except ValueError as e:
            return jsonify({'message': str(e)}), 400
        chain.notify_peers()
        return jsonify({'message': 'New block created',
                        'block_number': block['block_number'],
                        'records': block['records'],
                        'nonce': block['nonce'],
                        'previous_hash': block['previous_hash']}), 200

    @app.route('/certificates/lookup', methods=['GET'])
    def lookup():
        h = request.args.get('hash', '').strip().lower()
        issued, block = chain.find(h, 'issue', pending=True)
        if not issued:
            return jsonify({'status': 'not_found'}), 200
        if block is None:
            return jsonify({'status': 'pending'}), 200
        revoked = chain.find(h, 'revoke')[0]
        return jsonify({'status': 'revoked' if revoked else 'found',
                        'issuer': chain.issuers.get(issued['issuer_public_key'], 'Unknown issuer'),
                        'block_number': block['block_number'],
                        'recorded_at': block['timestamp']}), 200

    @app.route('/validate', methods=['GET'])
    def validate():
        ok, message = chain.check_chain(chain.chain)
        return jsonify({'valid': ok,
                        'message': 'Blockchain is valid' if ok else 'Blockchain has been tampered with! ' + message}), 200

    @app.route('/nodes/get', methods=['GET'])
    def get_nodes():
        return jsonify({'nodes': sorted(chain.nodes)}), 200

    @app.route('/nodes/resolve', methods=['GET'])
    def consensus():
        replaced = chain.resolve_conflicts()
        if replaced:
            return jsonify({'message': 'Our chain was replaced', 'new_chain': chain.chain}), 200
        return jsonify({'message': 'Our chain is authoritative', 'chain': chain.chain}), 200

    @app.route('/nodes/register', methods=['POST'])
    def register_node():
        nodes = request.form.get('nodes')
        if nodes is None:
            return jsonify({'message': 'Please supply a valid list of nodes'}), 400
        urls = [n for n in nodes.replace(' ', '').split(',') if n]
        if not urls:
            return jsonify({'message': 'Please supply a valid list of nodes'}), 400
        try:
            for node in urls:
                chain.register_node(node)
        except ValueError:
            return jsonify({'message': 'Peers must be written as host:port'}), 400
        return jsonify({'message': 'Nodes have been added',
                        'total_nodes': sorted(chain.nodes)}), 200

    return app


app = create_app()
blockchain = app.blockchain


if __name__ == '__main__':
    from argparse import ArgumentParser
    parser = ArgumentParser()
    parser.add_argument('-p', '--port', default=5001, type=int, help='port to listen to')
    parser.add_argument('--admin-key', default=None,
                        help='secret needed to register issuers '
                             '(or set BLOCKCHAIN_ADMIN_KEY; default "%s" is for demos only)' % DEFAULT_ADMIN_KEY)
    parser.add_argument('--debug', action='store_true', help='run Flask in debug mode')
    args = parser.parse_args()

    key = args.admin_key or os.environ.get('BLOCKCHAIN_ADMIN_KEY') or DEFAULT_ADMIN_KEY
    if key == DEFAULT_ADMIN_KEY:
        print('WARNING: using the default admin key "%s". Fine for a demo, not for anything real.' % DEFAULT_ADMIN_KEY)
    app = create_app(admin_key=key)
    app.run(host='127.0.0.1', port=args.port, debug=args.debug)
