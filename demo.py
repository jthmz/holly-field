"""Dry run the exact public package against a synthetic Linux endpoint."""
from pathlib import Path
from unittest.mock import patch
import hashlib,platform,tempfile
import build
release=build.ROOT/'dist'
body=(release/'Holly-Field.run').read_bytes()
assert body==build.package(build.build()).encode(), 'Rebuild before running the demo'
assert hashlib.sha256(body).hexdigest()==(release/'SHA256SUMS').read_text().split()[0]
script=body.decode().split("<<'HOLLY_FIELD_APP'\n")[1].split('\nHOLLY_FIELD_APP\n')[0]
ns={'__name__':'test','__package__':None}
exec(compile(script,'bundle','exec'),ns)
def cli(name,*args):
    value={'ip':'[{"addr_info":[{"family":"inet","scope":"global","local":"192.0.2.25"}]}]' if 'address' in args else '[{"dst":"default","dev":"eth0"}]',
           'ss':'LISTEN 0 4 0.0.0.0:8765 0.0.0.0:*',
           'nmcli':'ethernet:connected','systemctl':'active','timedatectl':'yes'}
    return value.get(name)
i=0
def evidence(path):
    global i
    if path=='/proc/net/dev':
        i+=1
        return 'example-adapter: '+' '.join(map(str,[i*1500,i*3,0,0,0,0,0,0,i*700,i*4,0,0,0,0,0,0]))
    return {'/proc/sys/net/ipv4/ip_forward':'0','/sys/module/apparmor/parameters/enabled':'Y','/etc/resolv.conf':'nameserver 192.0.2.1'}.get(path)
ns['run']=cli;ns['read']=evidence;ns['lock']=lambda:ns['unknown']('lock','MATE');ns['journal']=lambda:ns['unknown']('journal','journal')
ns['quota']=lambda:ns['obs']('space','disk usage','Synthetic measurement, 28% free.')
ns['inventory']=lambda:dict(total=500,missing=dict(Package=0,Architecture=0,Version=0,Maintainer=1),incomplete=1,duplicates=0,partial=0,invalid=0)
received=[]
with patch.object(platform,'system',return_value='Linux'):
    result=ns['gather'](received.append)
assert len(result['rows'])==21
assert len(received)==32
assert len(set(x['id'] for x in result['rows']))==21
result['run']='DEMO'+result['run'][:6]
assert len(result['samples'])==10 and result['inventory']['total']==500
page=ns['render'](result).replace('<body>', '<body><div style="text-align:center;background:#562060;color:white">FICTIONAL DEMO / SYNTHETIC INPUTS</div>')
assert not any(f in page for f in ['192.0.2.25','example-adapter','__RUN__','__HASH__'])
out=Path(tempfile.mkdtemp(prefix='holly-demo-'))/'sample.html'
out.write_bytes(page.encode())
print('Open the fictional report at',out)
print('Synthetic Linux run verified',len(result['rows']),len(received),'events, elapsed',result['elapsed'])
