import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.posture import inventory

class Ledger(unittest.TestCase):
    def test_scale_and_privacy(self):
        with TemporaryDirectory() as d:
            p=Path(d)/'status'
            self.assertIsNone(inventory(p))
            def pkg(i):
                return f'Package: private-{i}\nStatus: install ok installed\nArchitecture: amd64\nMaintainer: ExamplePerson\nVersion: 99.91\n\n'
            p.write_text(''.join(pkg(i) for i in range(2500))+pkg(0)+
                         'Package: incomplete\nStatus: hold ok installed\n\n'
                         'Package: removed\nStatus: deinstall ok config-files\n\n'
                         'Package: waiting\nStatus: install ok unpacked\n\n'
                         'Package: malformed\n')
            r=inventory(p)
            for field in ['private-', 'ExamplePerson','99.91','amd64']:
                self.assertNotIn(field,str(r))
            self.assertEqual(r['total'],2502)
            for key in ['duplicates','partial','incomplete','invalid']:
                self.assertEqual(r[key],1)
            self.assertEqual(r['missing'],dict(Package=0,Maintainer=1,Architecture=1,Version=1))
