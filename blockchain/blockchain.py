from flask import Flask, request, jsonify, render_template
from time import time
from flask_cors import CORS
from collections import OrderedDict
from uuid import uuid4
from urllib.parse import urlparse
import binascii
import hashlib
import json
import requests
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

MINING_DIFFICULTY = 2          # block hash must start with "00"
GENESIS_HASH = '0' * 64


class Blockchain:
    """Certificate registry. Each record stores only the SHA-256 hash of a certificate
    (name, number, recipient, expiry), signed by the issuer. Actions: 'issue' or 'revoke'."""

    def __init__(self):
        self.records = []        # pending (unmined) records
        self.chain = []
        self.nodes = set()
        self.issuers = {}        # issuer public key -> issuer name (accredited issuers)
        self.node_id = str(uuid4()).replace('-', '')
        self.create_block(0, GENESIS_HASH)

    def register_node(self, node_url):
        parsed_url = urlparse(node_url)
        if parsed_url.netloc:
            self.nodes.add(parsed_url.netloc)
        elif parsed_url.path:
            self.nodes.add(parsed_url.path)
        else:
            raise ValueError('Invalid URL')

    def create_block(self, nonce, previous_hash):
        block = {'block_number': len(self.chain) + 1,
                 'timestamp': time(),
                 'records': self.records,
                 'nonce': nonce,
                 'previous_hash': previous_hash}
        self.records = []
        self.chain.append(block)
        return block

    # ---------- hashing / proof of work ----------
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
        while not self.valid_proof(self.records, last_hash, nonce):
            nonce += 1
        return nonce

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
        except (ValueError, TypeError):
            return False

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
        if action not in ('issue', 'revoke'):
            return False, 'Unknown action'
        if len(cert_hash) != 64:
            return False, 'Invalid certificate hash'
        if issuer_public_key not in self.issuers:
            return False, 'Issuer is not registered'
        if not self.verify_signature(issuer_public_key, signature, cert_hash, action):
            return False, 'Invalid signature'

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

        self.records.append(OrderedDict({
            'issuer_public_key': issuer_public_key,
            'cert_hash': cert_hash,
            'action': action,
            'signature': signature
        }))
        return True, 'Record will be added to Block ' + str(len(self.chain) + 1)

    # ---------- validation / consensus ----------
    def valid_chain(self, chain):
        last_block = chain[0]
        for block in chain[1:]:
            if block['previous_hash'] != self.hash(last_block):
                return False
            if not self.valid_proof(block['records'], block['previous_hash'], block['nonce']):
                return False
            for r in block['records']:
                if not self.verify_signature(r['issuer_public_key'], r['signature'], r['cert_hash'], r['action']):
                    return False
            last_block = block
        return True

    def resolve_conflicts(self):
        new_chain = None
        max_length = len(self.chain)
        for node in self.nodes:
            response = requests.get('http://' + node + '/chain')
            if response.status_code == 200:
                length = response.json()['length']
                chain = response.json()['chain']
                if length > max_length and self.valid_chain(chain):
                    max_length = length
                    new_chain = chain
        if new_chain:
            self.chain = new_chain
            return True
        return False


blockchain = Blockchain()
app = Flask(__name__)
CORS(app)


@app.route('/')
def index():
    return render_template('./index.html')


@app.route('/configure')
def configure():
    return render_template('./configure.html')


@app.route('/records/get', methods=['GET'])
def get_records():
    return jsonify({'records': blockchain.records}), 200


@app.route('/records/new', methods=['POST'])
def new_record():
    values = request.form
    required = ['issuer_public_key', 'cert_hash', 'action', 'signature']
    if not all(k in values for k in required):
        return jsonify({'message': 'Missing values'}), 400
    ok, message = blockchain.submit_record(values['issuer_public_key'], values['cert_hash'],
                                           values['action'], values['signature'])
    return jsonify({'message': message}), (201 if ok else 406)


@app.route('/issuers/register', methods=['POST'])
def register_issuer():
    name = request.form.get('issuer_name', '').strip()
    key = request.form.get('issuer_public_key', '').strip()
    if not name or not key:
        return jsonify({'message': 'Issuer name and public key are required'}), 400
    try:
        RSA.import_key(binascii.unhexlify(key))
    except (ValueError, TypeError):
        return jsonify({'message': 'Invalid public key'}), 400
    blockchain.issuers[key] = name
    return jsonify({'message': 'Issuer "' + name + '" registered'}), 201


@app.route('/chain', methods=['GET'])
def get_chain():
    return jsonify({'chain': blockchain.chain,
                    'length': len(blockchain.chain),
                    'issuers': blockchain.issuers}), 200


@app.route('/mine', methods=['GET'])
def mine():
    if not blockchain.records:
        return jsonify({'message': 'No pending records. Issue a certificate before mining.'}), 400
    nonce = blockchain.proof_of_work()
    previous_hash = blockchain.hash(blockchain.chain[-1])
    block = blockchain.create_block(nonce, previous_hash)
    return jsonify({'message': 'New block created',
                    'block_number': block['block_number'],
                    'records': block['records'],
                    'nonce': block['nonce'],
                    'previous_hash': block['previous_hash']}), 200


@app.route('/certificates/lookup', methods=['GET'])
def lookup():
    h = request.args.get('hash', '')
    issued, block = blockchain.find(h, 'issue', pending=True)
    if not issued:
        return jsonify({'status': 'not_found'}), 200
    if block is None:
        return jsonify({'status': 'pending'}), 200
    revoked = blockchain.find(h, 'revoke')[0]
    return jsonify({'status': 'revoked' if revoked else 'found',
                    'issuer': blockchain.issuers.get(issued['issuer_public_key'], 'Unknown issuer'),
                    'block_number': block['block_number'],
                    'recorded_at': block['timestamp']}), 200


@app.route('/validate', methods=['GET'])
def validate():
    ok = blockchain.valid_chain(blockchain.chain)
    return jsonify({'valid': ok,
                    'message': 'Blockchain is valid' if ok else 'Blockchain has been tampered with!'}), 200


@app.route('/nodes/get', methods=['GET'])
def get_nodes():
    return jsonify({'nodes': list(blockchain.nodes)}), 200


@app.route('/nodes/resolve', methods=['GET'])
def consensus():
    replaced = blockchain.resolve_conflicts()
    if replaced:
        return jsonify({'message': 'Our chain was replaced', 'new_chain': blockchain.chain}), 200
    return jsonify({'message': 'Our chain is authoritative', 'chain': blockchain.chain}), 200


@app.route('/nodes/register', methods=['POST'])
def register_node():
    nodes = request.form.get('nodes')
    if nodes is None:
        return 'Error: Please supply a valid list of nodes', 400
    for node in nodes.replace(' ', '').split(','):
        blockchain.register_node(node)
    return jsonify({'message': 'Nodes have been added',
                    'total_nodes': list(blockchain.nodes)}), 200


if __name__ == '__main__':
    from argparse import ArgumentParser
    parser = ArgumentParser()
    parser.add_argument('-p', '--port', default=5001, type=int, help="port to listen to")
    args = parser.parse_args()
    app.run(host='127.0.0.1', port=args.port, debug=True)
