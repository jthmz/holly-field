import base64,hashlib,html,json,re,sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import build
from app import collect as c

class LocalTest(unittest.TestCase):
    def test_denied(self):
        with patch.object(c.platform,'system',return_value='Linux'),patch.object(c,'run',return_value=None),patch.object(c,'read',return_value=None):
            r=c.collect()
            self.assertEqual(len(r['rows']),8)
            self.assertTrue(all(x['state']=='unknown' for x in r['rows']))
    def test_linux(self):
        def runner(program,*args):
            return {'ip':'[{"addr_info":[{"family":"inet","scope":"global","local":"192.0.2.123"}]}]' if 'address' in args else '[{"dst":"default","dev":"eth0"}]',
              'ss':'LISTEN 0 4 0.0.0.0:4321 0.0.0.0:*\nLISTEN 0 4 [::1]:1066 [::]:*',
              'nmcli':'ethernet:connected','systemctl':'active','timedatectl':'no'}[program]
        with patch.object(c.platform,'system',return_value='Linux'),patch.object(c,'run',side_effect=runner),patch.object(c,'read',return_value='nameserver 192.0.2.66'):
            r=c.collect()
            self.assertEqual([x['id'] for x in r['rows'] if x['state']=='review'],['time','tcp'])
            self.assertNotIn('192.0.2.',json.dumps(r))
            self.assertNotIn('4321',str(r['rows']))
            self.assertEqual(r['rows'][0]['note'],'ethernet connected.')
    def test_missing_dns(self):
        with patch.object(c,'read',return_value='# generated\nnameserver invalid'):
            self.assertEqual(c.dns()['state'],'review')
    def test_no_hosts(self):
        self.assertEqual(c.tcp_summary(['127.0.0.1','[::1]','[::ffff:127.0.0.1]'],'ss')['state'],'observed')
        self.assertEqual(c.tcp_summary(['*'],'netstat')['state'],'review')
    def test_build(self):
        # The new build.py packages the Holly Field console into a self-extracting
        # installer. Validate the bundle is complete and the script is well formed.
        import io,tarfile
        tgz,script=build.build()
        self.assertIn(hashlib.sha256(tgz).hexdigest(),script)          # checksum embedded
        self.assertEqual(script.count('HOLLY_PAYLOAD'),2)               # heredoc open + close
        self.assertIn('id -u',script)                                   # refuses root
        names=tarfile.open(fileobj=io.BytesIO(tgz)).getnames()
        for needed in ('holly-field/holly/cli.py','holly-field/holly/web/deck.html',
                       'holly-field/holly/signatures/risk.json'):
            self.assertIn(needed,names)

if __name__=='__main__':unittest.main()
