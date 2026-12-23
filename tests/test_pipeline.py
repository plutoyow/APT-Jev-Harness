"""Small contract tests. Deterministic fixture values are used for unit tests only."""
import argparse, hashlib, json, os, tempfile, unittest, uuid
from unittest.mock import patch
from pathlib import Path
import numpy as np
from apt_jev import app
from apt_jev.online import dispatch, source
from apt_jev.shadow.core import read,save,sha,WORK,ROOT

class Fixture:
    contract={'fixture':'unit-test-only'}
    def __init__(self):
        self.metrics={'rows':0}
    def score(self,states):
        self.metrics['rows']+=len(states)
        self.last={'rows':len(states),'score_s':0.0}
        return np.ones(len(states),dtype='<f8')*.95

class Service(unittest.TestCase):
    def setUp(self):
        app.trusted()
        (ROOT/'tmp').mkdir(exist_ok=True,parents=True)
        WORK.mkdir(exist_ok=True,parents=True)
        self.temp=tempfile.TemporaryDirectory(dir=WORK,prefix='test_')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.specs=source.catalog(app.APP/'examples/events.jsonl')
        self.seal=app.intake(self.root,self.specs,1,False)
        app.inspect_spool(self.root,self.specs,self.seal)
    def test_queue_binding(self):
        self.assertRaises(ValueError,app.intake,self.root,self.specs,1,False)
        p=next(self.root.glob('spool/*/*.npz'))
        with p.open('ab') as f:f.write(b'x')
        self.assertRaises(ValueError,app.inspect_spool,self.root,self.specs,self.seal)
    def test_receipts_and_restore(self):
        f=Fixture()
        dispatch.warm()
        with patch.dict(os.environ,APT_JEV_TXT='1'):
            dispatch.dispatch(self.root,f,None,'APT-Jev',False,specs=self.specs)
            z=app.publish(self.root)
            self.assertGreater(z['alerts'],0)
            self.assertEqual(f.metrics['rows'],self.seal['totals']['admitted'])
            self.assertTrue(list(self.root.glob('delivery/*/*/*/*/events.txt')))
            again=Fixture()
            dispatch.dispatch(self.root,again,None,'APT-Jev',True,specs=self.specs)
            self.assertEqual(again.metrics['rows'],0)
            self.assertEqual(app.publish(self.root)['sha256'],z['sha256'])
            f=next(self.root.glob('delivery/*/*/*/*/events.jsonl'))
            with f.open('ab') as out:out.write(b'x')
            self.assertRaises(ValueError,app.publish,self.root)
    def test_wrong_source_identity(self):
        bad=[dict(self.specs[0],source_ids='0'*64)]
        self.assertRaises(ValueError,app.inspect_spool,self.root,bad,self.seal)
    def test_pause(self):
        (self.root/'pause').touch()
        with self.assertRaisesRegex(ValueError,'paused'):
            dispatch.dispatch(self.root,Fixture(),None,'APT-Jev',False,specs=self.specs)
        self.assertFalse((self.root/'sealed.json').exists())
