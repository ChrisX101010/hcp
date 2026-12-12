"""Test-only observation of the TLS 1.3 ServerHello. Does not log TLS records."""
import sys, pathlib, ssl, json
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import test_hcp_usb_peer as peer

def measure(curve=None):
    groups=[]
    def callback(conn,direction,version,content,kind,data):
        if direction!='read' or int(content)!=22 or int(kind)!=2:
            return
        i=38
        i+=1+data[i]+3
        end=i+2+int.from_bytes(data[i:i+2],'big')
        i+=2
        while i+4<=end and end==len(data):
            tag=int.from_bytes(data[i:i+2],'big')
            length=int.from_bytes(data[i+2:i+4],'big')
            i+=4
            if tag==51 and length>=4 and i+length<=end:
                groups.append(int.from_bytes(data[i:i+2],'big'))
            i+=length
    t=peer.UsbPeerTests()
    ctx=t.contexts()
    ctx[2]._msg_callback=callback
    if curve:
        ctx[0].set_ecdh_curve(curve)
    t.assertEqual(t.exchange(*ctx),(True,0))
    t.assertEqual(len(groups),1)
    return groups[0]

if __name__ == '__main__':
    peer.UsbPeerTests.setUpClass()
    try:
        print(json.dumps(dict(scope='Linux loopback peer probe only',openssl=ssl.OPENSSL_VERSION,
                              default_server_group=measure(),explicit_P256_server_group=measure('prime256v1'))))
    finally:
        peer.UsbPeerTests.doClassCleanups()
