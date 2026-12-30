"""Synthetic counters. No host configuration or remote systems are needed."""
import unittest
from unittest.mock import patch
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import posture as p
from app.stage import live_stage

class TestPosture(unittest.TestCase):
    def sample(self,values):
        events=[]
        with patch.object(p,"counters",side_effect=values),patch.object(p.time,"sleep"),patch.object(p.time,"monotonic",side_effect=[3,3,4,4,5]):
            rows=p.sample_link(events.append,seconds=2)
        return rows,events
    def test_deltas(self):
        rows,ev=self.sample([{"dev":(i*1000,i*500,i*2,i*4,0,0,i,0)} for i in range(3)])
        self.assertEqual(len(ev),2)
        self.assertEqual(len(rows),5)
        self.assertEqual([r["id"] for r in rows if r["state"]=="review"],["drops"])
        self.assertIn("2.0 kB in",rows[0]['note'])
    def test_counter_reset(self):
        a={"dev":(1,)*8}
        for second in [{"dev":(0,)*8},{"other":(2,)*8},{}]:
            rows,_=self.sample([a,second])
            self.assertTrue(all(x["state"]=="unknown" for x in rows))
    def test_display_error_does_not_repeat_checks(self):
        visits=[]
        with patch("app.stage._holly_field_window",side_effect=ValueError):
            def work(callback):
                visits.append(1)
                callback({"id":"sample"})
                return 12
            self.assertEqual(live_stage(work),12)
        self.assertEqual(len(visits),1)
    def test_no_interface_identity_in_readings(self):
        s=" veryprivate: "+" ".join(str(i) for i in range(16))
        with patch.object(p,'read',return_value=s):
            data=p.counters()
            self.assertEqual(data['veryprivate'],(0,8,1,9,2,10,3,11))
            rows,_=self.sample([data]*3)
            self.assertNotIn("veryprivate",str(rows))

if __name__=='__main__':unittest.main()
