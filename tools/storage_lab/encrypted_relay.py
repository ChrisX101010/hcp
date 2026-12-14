"""Experimental end-to-end encrypted synthetic file over HCP loopback TLS.
Runs from repository root. The receiving endpoint stores encrypted bytes only.
The keys live in this single test process. No production key management.
"""
import sys, asyncio, time, json, unittest, tempfile, hashlib, os
from pathlib import Path
from unittest import mock
sys.path[:0]=[str(Path(__file__).resolve().parents[1]),str(Path(__file__).resolve().parent)]
import test_hcp_usb_smb as lab
import hcp_usb_smb as smb
import archive_probe as pq

class ArchiveRelay(lab.SmbRelayTests):
    async def echo(self,reader,writer):
        try:
            with self.payload.open('xb') as f:
                left=self.count
                while left:
                    chunk=await reader.read(min(left,65536))
                    if not chunk: raise EOFError
                    left-=f.write(chunk)
                f.flush()
                os.fsync(f.fileno())
            writer.write(b'SYNC')
            await writer.drain()
            await reader.read(1)
        finally:
            await smb.close_writer(writer)

    async def test_archive(self):
        self.payload=Path(self.enterContext(tempfile.TemporaryDirectory()))/'object'
        original=hashlib.shake_256(b"hcp-offline-checksum-v1").digest(32*1024**2)
        key=pq.recipient()
        signer=pq.mldsa.MLDSA65PrivateKey.generate()
        context=b'HCP/loopback/sample/v1'
        body,sig=pq.seal(original,context,key.public_key(),signer)
        self.count=len(body)+len(sig)
        with lab.listener() as phone,lab.listener() as windows:
            self.enterContext(mock.patch.object(smb,"USB_PORT",phone.getsockname()[1]))
            self.enterContext(mock.patch.object(smb,"windows_usb_socket",lab.loopback_usb_socket))
            p=self.phone_session(phone)
            w=asyncio.create_task(self.one_session(windows,lambda raw,deadline:smb.windows_session(
                raw,(1,smb.LOOPBACK,smb.LOOPBACK),self.client_context,self.phone_pin,self.phone_approval,smb.SERVER_NAME,deadline)))
            r,out=await asyncio.open_connection(*windows.getsockname())
            for part in (sig,body):
                for i in range(0,len(part),262144):
                    out.write(part[i:i+262144])
                    await out.drain()
            self.assertEqual(await asyncio.wait_for(r.readexactly(4),10),b'SYNC')
            await smb.close_writer(out)
            await asyncio.wait_for(asyncio.gather(p,w),10)
        incoming=self.payload.read_bytes()
        self.assertEqual(len(incoming),self.count)
        def recover(data):
            return pq.unseal((data[len(sig):],data[:len(sig)]),context,key,signer.public_key())
        self.assertEqual(recover(incoming),original)
        with self.assertRaises(pq.InvalidSignature):
            recover(pq.flip(incoming))
        print(json.dumps(dict(scope="test adapter + HCP TLS loopback; temporary keys and synthetic file",plaintext_bytes=len(original),stored_bytes=self.count,sha256=hashlib.sha256(original).hexdigest(),signed_readback=True,changed_byte_rejected=True)))
if __name__=='__main__':
    unittest.main(defaultTest='ArchiveRelay.test_archive')
