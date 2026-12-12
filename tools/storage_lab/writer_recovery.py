"""Linux only. Run in repository root. Kill only our disposable child writer."""
from pathlib import Path
import sys, signal, os, tempfile, subprocess, uuid, json
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import hcp_usb_smb_capacity as cap

def require(condition):
    if not condition:
        raise RuntimeError('unexpected outcome')

def expect_failure(fn, reason):
    try:
        fn()
    except cap.CapacityError as e:
        require(str(e)==reason)
        return
    raise RuntimeError("did not reject")

def run(mode):
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        share=root/'share'
        share.mkdir()
        (root/'run.lock').touch()
        (root/'mode').write_text(mode+'\n')
        uid=uuid.uuid4()
        (share/cap.MARKER_NAME).write_text(str(uid)+'\n')
        manifest=root/'result.json'
        data=share/cap.PAYLOAD_NAME
        n=cap.SIZES[mode]
        if mode=='full':
            child=os.fork()
            if child==0:
                # Pause when write_capacity asks for chunk three. Bound even a failed test.
                gen=cap.data_chunks
                def stop_after_two(uid,total):
                    for i,chunk in enumerate(gen(uid,total)):
                        if i==2:
                            os.kill(os.getpid(),signal.SIGSTOP)
                            os._exit(2)
                        yield chunk
                cap.data_chunks=stop_after_two
                try: cap.write_capacity(share,manifest,uid,n,n)
                finally: os._exit(3)
            _,status=os.waitpid(child,os.WUNTRACED)
            require(os.WIFSTOPPED(status))
            os.kill(child,signal.SIGKILL)
            require(os.waitpid(child,0)[1]==signal.SIGKILL)
            require(data.stat().st_size==2*cap.CHUNK_BYTES)
            expect_failure(lambda:cap.read_manifest(manifest,cap.manifest_start(uid,n,n)),'invalid_manifest')
            expect_failure(lambda:cap.read_capacity(share,uid,n),'payload_size_mismatch')
            expect_failure(lambda:cap.write_capacity(share,manifest,uid,n,n),'unexpected_share_contents')
            action='inspect-unfinished'
        else:
            result=cap.write_capacity(share,manifest,uid,n,n)
            require(cap.read_manifest(manifest,cap.manifest_start(uid,n,n))==result)
            action='inspect'
        cmd=[sys.executable,'-I','-B',cap.__file__,action,'--size',mode,'--run-id',str(uid),'--data-directory',str(share)]
        record=json.loads(subprocess.check_output(cmd))
        require(record['bytes']==data.stat().st_size and record['allocated_bytes']>=record['bytes'])
        if mode=='smoke':
            require(record['sha256']==result['sha256'])
        else:
            with data.open('r+b') as out:
                b=out.read(1)
                out.seek(0)
                out.write(bytes([b[0]^1]))
            proc=subprocess.run(cmd,capture_output=True)
            require(proc.returncode==1 and json.loads(proc.stdout)['reason']=='payload_content_mismatch')
        return record
if __name__ == '__main__':
    print(json.dumps({'scope':'local temp filesystem, no USB or power loss','killed_writer':run('full'),'fresh_run':run('smoke')},indent=2))
