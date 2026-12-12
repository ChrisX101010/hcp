"""Run from HCP repo root alongside tools/. Synthetic streams only."""
import sys, pathlib, asyncio, hashlib, time, json, unittest
from unittest import mock
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import test_hcp_usb_smb as lab
import hcp_usb_smb as smb
N=100_000_000_000
class Load(lab.SmbRelayTests):
    async def one_session(self, entrance, handle):
        raw,_=await asyncio.get_running_loop().sock_accept(entrance)
        with raw:
            await handle(raw,time.monotonic()+3600)

    async def echo(self,reader,writer):
        h=hashlib.sha256()
        n=0
        try:
            while n<N:
                data=await reader.read(min(262144,N-n))
                if not data: return
                n+=len(data)
                h.update(data)
            self.received=(n,h.hexdigest())
            writer.write(h.digest())
            await writer.drain()
            await reader.read(1)
        finally:
            await smb.close_writer(writer)

    async def test_load(self):
        asyncio.get_running_loop().set_debug(False)
        with lab.listener() as phone, lab.listener() as windows:
            self.enterContext(mock.patch.object(smb,"USB_PORT",phone.getsockname()[1]))
            self.enterContext(mock.patch.object(smb,"windows_usb_socket",lab.loopback_usb_socket))
            p=self.phone_session(phone)
            w=asyncio.create_task(self.one_session(windows,lambda raw,deadline:smb.windows_session(
                raw,(1,smb.LOOPBACK,smb.LOOPBACK),self.client_context,self.phone_pin,self.phone_approval,smb.SERVER_NAME,deadline)))
            r,out=await asyncio.open_connection(*windows.getsockname())
            chunk=bytearray(hashlib.shake_256(b'load-v1').digest(1048576))
            h=hashlib.sha256()
            start=time.monotonic()
            mark=1
            try:
                for pos in range(0,N,len(chunk)):
                    chunk[:8]=pos.to_bytes(8,'big')
                    data=bytes(chunk[:N-pos]) if N-pos<len(chunk) else bytes(chunk)
                    h.update(data)
                    out.write(data)
                    await out.drain()
                    if pos>=mark*10**9:
                        print(mark,round(time.monotonic()-start,2),flush=True)
                        mark+=5
                self.assertEqual(await asyncio.wait_for(r.readexactly(32),30),h.digest())
                self.assertEqual(self.received,(N,h.hexdigest()))
            finally:
                await smb.close_writer(out)
                await asyncio.wait_for(asyncio.gather(p,w),10)
            print(json.dumps(dict(scope="HCP TLS relay loopback, memory sink, no SMB or USB",bytes=N,sha256=h.hexdigest(),elapsed_s=round(time.monotonic()-start,2))))
if __name__=='__main__':
    if sys.argv[1:] != ["--100gb"]:
        raise SystemExit("Pass --100gb for the 100 GB in-memory loopback test")
    unittest.main(argv=[sys.argv[0]], defaultTest="Load.test_load")
