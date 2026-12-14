"""Transport failure during file write. Disposable Linux loopback only."""
import sys, asyncio, hashlib, json, unittest, uuid, tempfile
from unittest import mock
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import test_hcp_usb_smb as lab
import hcp_usb_smb as smb
import hcp_usb_smb_capacity as cap

class Failure(lab.SmbRelayTests):
    async def echo(self,reader,writer):
        self.backend_connections+=1
        first=self.backend_connections==1
        root,uid=self.attempts[int(not first)]
        n=0
        try:
            with (root/cap.PAYLOAD_NAME).open('xb') as f:
                while n<self.target:
                    b=await reader.read(min(65536,self.target-n))
                    if not b: break
                    n+=f.write(b)
                    if first and n>=8*1024**2:
                        self.cut.set()
                await asyncio.to_thread(cap.sync, f)
            if n==self.target:
                writer.write(b'OK')
                await writer.drain()
                await reader.read(1)
        finally:
            await smb.close_writer(writer)
            self.finished.set()

    async def test_interrupt(self):
        self.target=cap.SIZES['smoke']
        self.cut=asyncio.Event()
        self.attempts=[]
        directory=Path(self.enterContext(tempfile.TemporaryDirectory()))
        report=[]
        for i in range(2):
            root=directory/str(i)
            root.mkdir()
            uid=uuid.uuid4()
            (root/cap.MARKER_NAME).write_text(str(uid)+'\n')
            self.attempts.append((root,uid))
            self.finished=asyncio.Event()
            with lab.listener() as phone,lab.listener() as windows:
                self.enterContext(mock.patch.object(smb,"USB_PORT",phone.getsockname()[1]))
                self.enterContext(mock.patch.object(smb,"windows_usb_socket",lab.loopback_usb_socket))
                p=self.phone_session(phone)
                w=asyncio.create_task(self.one_session(windows,lambda raw,deadline:smb.windows_session(
                    raw,(1,smb.LOOPBACK,smb.LOOPBACK),self.client_context,self.phone_pin,self.phone_approval,smb.SERVER_NAME,deadline)))
                r,out=await asyncio.open_connection(*windows.getsockname())
                count=0
                digest=hashlib.sha256()
                chunks = iter(cap.data_chunks(uid, self.target))
                while (chunk := await asyncio.to_thread(next, chunks, None)) is not None:
                    out.write(chunk)
                    digest.update(chunk)
                    count+=len(chunk)
                    await out.drain()
                    if i==0 and self.cut.is_set():
                        self.assertLess(count,self.target)
                        out.transport.abort()
                        break
                if i==1:
                    self.assertEqual(await asyncio.wait_for(r.readexactly(2),10),b'OK')
                    await smb.close_writer(out)
                await asyncio.wait_for(self.finished.wait(),10)
                await asyncio.wait_for(asyncio.gather(p,w),10)
                result = await asyncio.to_thread(
                    cap.read_capacity, root, uid, self.target, inspect=True, unfinished=i == 0
                )
                if i==0:
                    self.assertGreater(result['bytes'],0)
                    with self.assertRaisesRegex(cap.CapacityError,'payload_size_mismatch'):
                        await asyncio.to_thread(cap.read_capacity, root, uid, self.target)
                else:
                    self.assertEqual(result['sha256'],digest.hexdigest())
                report.append(result)
        self.assertEqual(self.backend_connections,2)
        print(json.dumps(dict(scope='loopback client abort, synthetic file sink, no SMB, no USB',interrupted=report[0],fresh=report[1])))
if __name__=='__main__':
    unittest.main(defaultTest="Failure.test_interrupt")
