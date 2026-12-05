from flask import Flask, render_template, jsonify, request
from datetime import date
import binascii
import hashlib
import json
import requests
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

NODE_URL = 'http://127.0.0.1:5001'   # change here, or start the client with --node


def certificate_hash(name, number, recipient, expiry):
    """SHA-256 of the certificate's name, number, recipient and expiry (fixed key order)."""
    data = json.dumps({'name': name.strip(), 'number': number.strip(),
                       'recipient': recipient.strip(), 'expiry': expiry.strip()}, sort_keys=True)
    return hashlib.sha256(data.encode('utf8')).hexdigest()


def sign_record(private_key_hex, issuer_public_key, cert_hash, action):
    message = json.dumps({'issuer_public_key': issuer_public_key,
                          'cert_hash': cert_hash,
                          'action': action}, sort_keys=True)
    key = RSA.import_key(binascii.unhexlify(private_key_hex))
    signature = pkcs1_15.new(key).sign(SHA256.new(message.encode('utf8')))
    return binascii.hexlify(signature).decode('ascii')


app = Flask(__name__)


@app.context_processor
def inject_node_url():
    return {'node_url': NODE_URL}


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/issue')
def issue():
    return render_template('issue.html')


@app.route('/verify')
def verify():
    return render_template('verify.html')


@app.route('/view/records')
def view_records():
    return render_template('view_records.html')


@app.route('/wallet/new')
def new_wallet():
    private_key = RSA.generate(2048)
    return jsonify({
        'private_key': binascii.hexlify(private_key.export_key(format='DER')).decode('ascii'),
        'public_key': binascii.hexlify(private_key.publickey().export_key(format='DER')).decode('ascii')
    }), 200


@app.route('/generate/record', methods=['POST'])
def generate_record():
    f = request.form
    action = f.get('action', 'issue')
    try:
        date.fromisoformat(f['expiry'].strip())
        cert_hash = certificate_hash(f['name'], f['number'], f['recipient'], f['expiry'])
        public_key = f['issuer_public_key'].strip()
        signature = sign_record(f['issuer_private_key'].strip(), public_key, cert_hash, action)
    except KeyError:
        return jsonify({'message': 'Please fill in every field'}), 400
    except ValueError:
        return jsonify({'message': 'Check the expiry date (YYYY-MM-DD) and the issuer keys'}), 400
    return jsonify({'record': {'issuer_public_key': public_key, 'cert_hash': cert_hash, 'action': action},
                    'signature': signature}), 200


@app.route('/verify/certificate', methods=['POST'])
def verify_certificate():
    f = request.form
    try:
        expiry = date.fromisoformat(f['expiry'].strip())
    except (KeyError, ValueError):
        return jsonify({'message': 'Expiry must be a valid date (YYYY-MM-DD)'}), 400
    try:
        cert_hash = certificate_hash(f['name'], f['number'], f['recipient'], f['expiry'])
        r = requests.get(NODE_URL.rstrip('/') + '/certificates/lookup',
                         params={'hash': cert_hash}, timeout=5)
        r.raise_for_status()
        result = r.json()
    except KeyError:
        return jsonify({'message': 'Please fill in every field'}), 400
    except requests.RequestException:
        return jsonify({'message': 'Could not reach the blockchain node'}), 502

    status = result['status']
    if status == 'found' and expiry < date.today():
        status = 'expired'
    return jsonify({'status': status, 'hash': cert_hash,
                    'issuer': result.get('issuer'), 'block_number': result.get('block_number')}), 200


if __name__ == '__main__':
    from argparse import ArgumentParser
    parser = ArgumentParser()
    parser.add_argument('-p', '--port', default=8000, type=int, help='port')
    parser.add_argument('--node', default=NODE_URL, help='blockchain node URL')
    args = parser.parse_args()
    NODE_URL = args.node
    app.run(host='127.0.0.1', port=args.port, debug=True)
