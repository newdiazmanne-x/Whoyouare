#!/usr/bin/env python3
"""Opt-in, single-owner WebAuthn pilot. No shell or remote-control endpoint."""
import argparse
import base64
import hmac
import json
import os
import secrets
import sqlite3
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit

from webauthn import (generate_registration_options, generate_authentication_options,
    verify_registration_response, verify_authentication_response, options_to_json,
    base64url_to_bytes)
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
    UserVerificationRequirement, PublicKeyCredentialDescriptor, ResidentKeyRequirement)

UV = UserVerificationRequirement.REQUIRED

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')

class GateError(ValueError):
    pass

class Gate:
    def __init__(self, origin, db):
        u = urlsplit(origin)
        if (u.scheme, u.hostname) != ('http', 'localhost') and not (
            u.scheme == 'https' and u.hostname and u.hostname.endswith('.ts.net')):
            raise GateError('Use http://localhost:PORT or the exact private Tailscale HTTPS origin.')
        if u.username or u.password or u.path or u.query or u.fragment or origin != f'{u.scheme}://{u.netloc}':
            raise GateError('Origin must contain scheme and host only, with optional port.')
        self.origin, self.rp = origin, u.hostname
        self.db = sqlite3.connect(db)
        self.db.execute('CREATE TABLE IF NOT EXISTS keys (id BLOB PRIMARY KEY, pub BLOB NOT NULL, counter INTEGER NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, val BLOB NOT NULL)')
        self.db.execute('INSERT OR IGNORE INTO config VALUES (?,?)', ('user', secrets.token_bytes(32)))
        self.db.execute('INSERT OR IGNORE INTO config VALUES (?,?)', ('origin', origin))
        self.db.commit()
        if self.db.execute("SELECT val FROM config WHERE key='origin'").fetchone()[0] != origin:
            raise GateError('The database belongs to a different origin; use a separate database.')
        self.user = self.db.execute("SELECT val FROM config WHERE key='user'").fetchone()[0]
        self.pending, self.sessions = {}, {}
        self.new_code()

    def new_code(self):
        self.code = secrets.token_urlsafe(24)
        self.code_expiry = time.monotonic() + 600

    def check_code(self, code):
        if not isinstance(code, str) or time.monotonic() >= self.code_expiry or not hmac.compare_digest(code, self.code):
            raise GateError('Enrollment code invalid or expired. Restart locally for a fresh code.')

    def prune(self):
        now = time.monotonic()
        self.pending = {k:v for k,v in self.pending.items() if v[2] > now}
        self.sessions = {k:v for k,v in self.sessions.items() if v > now}

    def descriptors(self):
        return [PublicKeyCredentialDescriptor(id=r[0]) for r in self.db.execute('SELECT id FROM keys')]

    def begin(self, kind, code=None):
        self.prune()
        if len(self.pending) >= 32:
            raise GateError('Too many attempts. Wait two minutes.')
        if kind == 'enroll':
            self.check_code(code)
            opts = generate_registration_options(rp_id=self.rp, rp_name='NTYDO Sky',
                user_name='lab-owner', user_id=self.user, user_display_name='NTYDO owner',
                authenticator_selection=AuthenticatorSelectionCriteria(
                    resident_key=ResidentKeyRequirement.PREFERRED, user_verification=UV),
                exclude_credentials=self.descriptors(), timeout=120000)
        elif kind == 'verify':
            if not self.descriptors():
                raise GateError('Enroll a passkey first.')
            opts = generate_authentication_options(rp_id=self.rp,
                allow_credentials=self.descriptors(), user_verification=UV, timeout=120000)
        else:
            raise GateError('Unknown operation.')
        key = secrets.token_urlsafe(32)
        self.pending[key] = (kind, opts.challenge, time.monotonic()+120)
        return {'attempt':key, 'options':json.loads(options_to_json(opts))}

    def finish(self, kind, attempt, credential, code=None):
        self.prune()
        rec = self.pending.pop(attempt, None)
        if not rec or rec[0] != kind:
            raise GateError('Expired, invalid or already-used challenge.')
        kw = dict(credential=credential, expected_challenge=rec[1],
                  expected_rp_id=self.rp, expected_origin=self.origin,
                  require_user_verification=True)
        if kind == 'enroll':
            self.check_code(code)
            v = verify_registration_response(**kw)
            try:
                self.db.execute('INSERT INTO keys VALUES (?,?,?)',
                                (v.credential_id,v.credential_public_key,v.sign_count))
                self.db.commit()
            except sqlite3.IntegrityError:
                raise GateError('This passkey is already enrolled.')
            self.new_code()
            print('Enrolled. Next one-time enrollment code:',self.code,flush=True)
            return {'ok':True,'message':'Passkey enrolled. Verify to continue.'}
        cid = base64url_to_bytes(credential['id'])
        row = self.db.execute('SELECT pub,counter FROM keys WHERE id=?',(cid,)).fetchone()
        if not row:
            raise GateError('Unknown credential.')
        v = verify_authentication_response(**kw, credential_public_key=row[0],
                                            credential_current_sign_count=row[1])
        self.db.execute('UPDATE keys SET counter=? WHERE id=?',(v.new_sign_count,cid))
        self.db.commit()
        if len(self.sessions) >= 32:
            self.sessions.clear()
        token = secrets.token_urlsafe(32)
        self.sessions[token] = time.monotonic()+300
        return {'ok':True,'session':token}

    def status(self, token):
        self.prune()
        if not isinstance(token,str) or token not in self.sessions:
            raise GateError('Verification required.')
        return {'ok':True,'message':'Owner verified by passkey for this private lab pilot.'}

    def close(self):
        self.db.close()

def serve(gate, port):
    page = Path(__file__).with_name('index.html').read_bytes()
    class H(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(8)
        def log_message(self, *_):
            pass
        def send(self, status, body, typ='application/json'):
            if not isinstance(body,bytes):
                body = json.dumps(body).encode()
            self.send_response(status)
            for k,v in [('Content-Type',typ),('Content-Length',str(len(body))),
                        ('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),
                        ('X-Frame-Options','DENY'),('Referrer-Policy','no-referrer'),
                        ('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")]:
                self.send_header(k,v)
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            if self.path == '/':
                self.send(200,page,'text/html; charset=utf-8')
            else:
                self.send(404,{'error':'Not found'})
        def do_POST(self):
            if self.headers.get('Origin') != gate.origin:
                self.send(403,{'error':'Origin refused'}); return
            try:
                n = int(self.headers.get('Content-Length','0'))
                if not 0 < n <= 65536 or self.headers.get_content_type() != 'application/json':
                    raise GateError('Invalid request.')
                d = json.loads(self.rfile.read(n))
                if not isinstance(d,dict):
                    raise GateError('Invalid request.')
                if self.path == '/begin':
                    result = gate.begin(d.get('kind'),d.get('code'))
                elif self.path == '/finish':
                    result = gate.finish(d.get('kind'),d.get('attempt'),d.get('credential'),d.get('code'))
                elif self.path == '/status':
                    result = gate.status(d.get('session'))
                else:
                    self.send(404,{'error':'Not found'}); return
                self.send(200,result)
            except GateError as e:
                self.send(400,{'error':str(e)})
            except Exception:
                self.send(400,{'error':'Verification failed. Try again.'})
    with HTTPServer(('127.0.0.1',port),H) as server:
        print('Open:',gate.origin,'(loopback listener)',flush=True)
        print('One-time enrollment code (10 min):',gate.code,flush=True)
        server.serve_forever()

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--port',type=int,default=8766)
    p.add_argument('--origin')
    p.add_argument('--db',type=Path)
    args = p.parse_args()
    origin = args.origin or f'http://localhost:{args.port}'
    if origin.startswith('http://') and origin != f'http://localhost:{args.port}':
        p.error('Localhost origin port must match --port.')
    os.umask(0o077)
    db = args.db or Path(os.environ.get('XDG_STATE_HOME',str(Path.home()/'.local/state')))/'ntydo-passkey'/('tailnet.sqlite' if origin.startswith('https:') else 'local.sqlite')
    db.parent.mkdir(parents=True,exist_ok=True)
    g = Gate(origin,db)
    try:
        serve(g,args.port)
    except KeyboardInterrupt:
        pass
    finally:
        g.close()

if __name__ == '__main__':
    main()
