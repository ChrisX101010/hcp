"""Disposable key recovery test. Two separate interpreters and a trusted parent.
Test only. The parent passes a random wrapping password and signer public key by pipe.
"""
import json,sys,os,secrets,subprocess,tempfile,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import archive_probe as a
from cryptography.hazmat.primitives import serialization as ser

info=b'archive-test/recovery/v1'

def produce(folder,secret):
    left=a.mlkem.MLKEM768PrivateKey.generate()
    right=a.x25519.X25519PrivateKey.generate()
    signer=a.mldsa.MLDSA65PrivateKey.generate()
    recipient=a.h.MLKEM768X25519PrivateKey(left,right)
    for key,name in [(left,'pq'),(right,'classic')]:
        with (folder/name).open('xb') as f:
            f.write(key.private_bytes(ser.Encoding.DER,ser.PrivateFormat.PKCS8,ser.BestAvailableEncryption(secret)))
            f.flush()
            os.fsync(f.fileno())
    data=hashlib.shake_256(b'hcp-offline-checksum-v1').digest(32*1024**2)
    body,sig=a.seal(data,info,recipient.public_key(),signer)
    for name,blob in [('body',body),('signature',sig)]:
        with (folder/name).open('xb') as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
    sys.stdout.buffer.write(signer.public_key().public_bytes_raw())

def restore(folder,secret):
    signer=a.mldsa.MLDSA65PublicKey.from_public_bytes(sys.stdin.buffer.read())
    keys=[ser.load_der_private_key((folder/name).read_bytes(),secret) for name in ('pq','classic')]
    key=a.h.MLKEM768X25519PrivateKey(*keys)
    pair=tuple((folder/name).read_bytes() for name in ('body','signature'))
    data=a.unseal(pair,info,key,signer)
    print(hashlib.sha256(data).hexdigest())

def main():
    if len(sys.argv)>1:
        if len(sys.argv)!=2 or sys.argv[1] not in ('produce','restore'):
            raise SystemExit('Run without arguments in an isolated test environment')
        folder=Path.cwd()
        if not (folder/'.test-run').is_file():
            raise SystemExit('Missing test fixture')
        secret=sys.stdin.buffer.read(32)
        if len(secret)!=32: raise RuntimeError()
        if sys.argv[1]=='produce':
            produce(folder,secret)
        elif sys.argv[1]=='restore':
            try: restore(folder,secret)
            except ValueError: sys.exit(42)
        return
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp)/'.test-run').touch()
        secret=secrets.token_bytes(32)
        def child(action,pipe):
            return subprocess.run([sys.executable,'-I','-B',str(Path(__file__).resolve()),action],cwd=tmp,
                                  input=pipe,capture_output=True,timeout=30)
        created=child('produce',secret)
        created.check_returncode()
        wrong=child('restore',secrets.token_bytes(32)+created.stdout)
        if wrong.returncode!=42 or wrong.stdout: raise RuntimeError("wrong password test failed")
        verified=child('restore',secret+created.stdout)
        verified.check_returncode()
        digest=verified.stdout.decode().strip()
        if digest!='db7231023aa24f91c2ff3d8f290506bad1a6ff3eb98c9b552e468aa7b65b6c00':
            raise RuntimeError('data mismatch')
        print(json.dumps(dict(scope='new process, no reboot',wrong_password_rejected=True,
                             encrypted_key_restore=True,sha256=digest)))
if __name__=='__main__':
    main()
