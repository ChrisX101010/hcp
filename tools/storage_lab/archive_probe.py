"""Isolated feasibility test on disposable data only (cryptography==50.0.0).
Never pass real files. Keys are temporary. No production archive format.
"""
import json, hashlib, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import hpke as h
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519, mldsa
from cryptography.exceptions import InvalidSignature, InvalidTag

suite = h.Suite(h.KEM.MLKEM768_X25519, h.KDF.HKDF_SHA384, h.AEAD.AES_256_GCM)
domain = b'HCP local archive experiment 1'
def recipient():
    return h.MLKEM768X25519PrivateKey(mlkem.MLKEM768PrivateKey.generate(),
                                      x25519.X25519PrivateKey.generate())

def seal(message, context, public, signer):
    envelope=suite.encrypt(message,public,context)
    return envelope, signer.sign(envelope,context=domain)

def unseal(pair,context,key,trusted):
    envelope,signature=pair
    trusted.verify(signature,envelope,context=domain)
    return suite.decrypt(envelope,key,context)

def flip(blob):
    return blob[:-1]+bytes([blob[-1]^1])

def run():
    results={}
    def check(label,valid):
        if not valid:
            raise RuntimeError(label)
        results[label]='PASS'
    def reject(label,exc,fn):
        try: fn()
        except exc: check(label,True)
        else: raise RuntimeError(label)
    original=hashlib.shake_256(b"hcp-offline-checksum-v1").digest(32*1024**2)
    alice=recipient()
    bob=recipient()
    signer=mldsa.MLDSA65PrivateKey.generate()
    trusted=signer.public_key()
    context=b'hcp-test/sample/version/2'
    with tempfile.TemporaryDirectory() as tmp:
        body,sig=seal(original,context,alice.public_key(),signer)
        paths=[Path(tmp)/name for name in ('ciphertext','signature')]
        for path,content in zip(paths,(body,sig)):
            with path.open('xb') as f:
                f.write(content)
        pair=tuple(path.read_bytes() for path in paths)
        check('readback',unseal(pair,context,alice,trusted)==original)
        reject('wrong_recipient',InvalidTag,lambda:unseal(pair,context,bob,trusted))
        reject('wrong_expected_version',InvalidTag,lambda:unseal(pair,b'hcp-test/sample/version/3',alice,trusted))
        reject('changed_signature',InvalidSignature,lambda:unseal((body,flip(sig)),context,alice,trusted))
        reject('truncated',InvalidSignature,lambda:unseal((body[:-1],sig),context,alice,trusted))
        reject('changed_ciphertext',InvalidSignature,lambda:unseal((flip(body),sig),context,alice,trusted))
        reject('aead_independent',InvalidTag,lambda:suite.decrypt(flip(body),alice,context))
        other=seal(b'replacement',context,alice.public_key(),mldsa.MLDSA65PrivateKey.generate())
        reject('substitute_signer',InvalidSignature,lambda:unseal(other,context,alice,trusted))
        new=seal(unseal(pair,context,alice,trusted),context,bob.public_key(),signer)
        check('reencrypt_new_recipient',unseal(new,context,bob,trusted)==original)
        reject('old_key_on_new_copy',InvalidTag,lambda:unseal(new,context,alice,trusted))
    return dict(scope='standalone, ephemeral keys, no HCP integration',bytes=len(original),
                sha256=hashlib.sha256(original).hexdigest(),checks=results)
if __name__=='__main__':
    print(json.dumps(run(),indent=2))
