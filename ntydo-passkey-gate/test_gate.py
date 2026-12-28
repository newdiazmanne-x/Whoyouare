import contextlib, hashlib, io, json, secrets, struct, unittest
import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from gate import Gate, GateError, b64

class TestGate(unittest.TestCase):
    def setUp(self):
        self.g = Gate('http://localhost:8766', ':memory:')
        self.pk = ec.generate_private_key(ec.SECP256R1())
        self.cid = secrets.token_bytes(32)
        self.rphash = hashlib.sha256(b'localhost').digest()
    def tearDown(self):
        self.g.close()
    def client(self,b,kind,origin=None):
        return json.dumps({'type':kind,'challenge':b['options']['challenge'],
            'origin':origin or self.g.origin,'crossOrigin':False}).encode()
    def reg(self,b,flags=0x45,origin=None):
        p=self.pk.public_key().public_numbers()
        cose=cbor2.dumps({1:2,3:-7,-1:1,-2:p.x.to_bytes(32,'big'),-3:p.y.to_bytes(32,'big')})
        auth=self.rphash+bytes([flags])+struct.pack('>I',0)+bytes(16)+struct.pack('>H',len(self.cid))+self.cid+cose
        return {'id':b64(self.cid),'rawId':b64(self.cid),'type':'public-key',
            'response':{'clientDataJSON':b64(self.client(b,'webauthn.create',origin)),
            'attestationObject':b64(cbor2.dumps({'fmt':'none','attStmt':{},'authData':auth}))}}
    def assertion(self,b,flags=5,origin=None):
        client=self.client(b,'webauthn.get',origin)
        auth=self.rphash+bytes([flags])+struct.pack('>I',1)
        sig=self.pk.sign(auth+hashlib.sha256(client).digest(),ec.ECDSA(hashes.SHA256()))
        return {'id':b64(self.cid),'rawId':b64(self.cid),'type':'public-key',
            'response':{'clientDataJSON':b64(client),'authenticatorData':b64(auth),'signature':b64(sig)}}
    def enroll(self):
        code=self.g.code
        b=self.g.begin('enroll',code)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.g.finish('enroll',b['attempt'],self.reg(b),code)['ok'])
    def test_full_crypto_roundtrip_and_replay(self):
        self.enroll()
        b=self.g.begin('verify')
        a=self.assertion(b)
        result=self.g.finish('verify',b['attempt'],a)
        self.assertTrue(self.g.status(result['session'])['ok'])
        with self.assertRaises(GateError):
            self.g.finish('verify',b['attempt'],a)
    def test_wrong_origin(self):
        self.enroll()
        b=self.g.begin('verify')
        with self.assertRaises(Exception):
            self.g.finish('verify',b['attempt'],self.assertion(b,origin='https://evil.invalid'))
    def test_requires_uv(self):
        b=self.g.begin('enroll',self.g.code)
        with self.assertRaises(Exception):
            self.g.finish('enroll',b['attempt'],self.reg(b,flags=0x41),self.g.code)
        self.enroll()
        b=self.g.begin('verify')
        with self.assertRaises(Exception):
            self.g.finish('verify',b['attempt'],self.assertion(b,flags=1))
    def test_secret_rotation(self):
        old=self.g.code
        self.enroll()
        with self.assertRaises(GateError): self.g.begin('enroll',old)
    def test_unenrolled_and_no_session(self):
        with self.assertRaises(GateError): self.g.begin('verify')
        with self.assertRaises(GateError): self.g.begin('enroll','wrong')
        with self.assertRaises(GateError): self.g.status('wrong')
    def test_reject_signature_tamper(self):
        self.enroll()
        b=self.g.begin('verify')
        a=self.assertion(b)
        a['response']['signature']=b64(bytes(70))
        with self.assertRaises(Exception): self.g.finish('verify',b['attempt'],a)
if __name__ == '__main__':
    unittest.main()
