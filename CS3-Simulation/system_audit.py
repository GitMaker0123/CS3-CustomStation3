# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic integration smoke tests; never a hardware certification."""
import unittest
from dataclasses import replace
from pathlib import Path
import subprocess
import tempfile
import os
from prs_engine import PS3, compare, rpcs3_status

class Audit(unittest.TestCase):
    def test_reference(self):
        ref = PS3()
        self.assertTrue(all(compare(ref, replace(ref, firmware=493)).values()))
    def test_faults(self):
        for flash in ('NOR', 'NAND'):
            for fault in ('power','boot','flash','memory','unknown'):
                with self.subTest(flash=flash, fault=fault):
                    ref = PS3(flash=flash)
                    self.assertFalse(ref.inject(fault).healthy())
                    self.assertTrue(ref.healthy())
    def test_storage(self):
        ref = PS3()
        self.assertEqual(ref.allocate(ref.hdd).used, ref.hdd)
        for n in (-1, ref.hdd+1, True):
            with self.assertRaises(ValueError): ref.allocate(n)
    def test_bridge(self):
        here = Path(__file__).resolve().parent
        header = here.parent / 'CS3-GuardianSyst' / 'Kernel'
        if not header.is_dir():
            header = Path(os.environ['CS3_HEADER_DIR'])
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp)/'bridge'
            cc = os.environ.get('CC','gcc')
            if cc not in ('gcc','clang'): raise ValueError('unsupported compiler')
            subprocess.run([cc,'-std=c99','-Wall','-Wextra','-Werror','-pedantic',
                '-fsanitize=address,undefined','-fno-sanitize-recover=all','-no-pie',
                '-I'+str(header),'-DCS3_GUARDIAN_BRIDGE_SELFTEST',
                str(here/'guardian_bridge.c'),'-o',str(binary)],check=True,timeout=60)
            subprocess.run([str(binary)],check=True,timeout=60)
    def test_linked_guardians(self):
        import json
        here = Path(__file__).resolve().parent
        root = here.parent / 'CS3-GuardianSyst'
        inventory = json.loads((root / 'Configurations/required_modules.json').read_text())['required_modules']
        self.assertEqual(len(inventory), 14)
        self.assertEqual(len(set(inventory)), 14)
        cc = os.environ.get('CC', 'gcc')
        self.assertIn(cc, ('gcc', 'clang'))
        flags = ['-std=c99','-Wall','-Wextra','-Werror','-pedantic','-fsanitize=address,undefined','-fno-sanitize-recover=all','-no-pie','-I'+str(root/'Kernel')]
        with tempfile.TemporaryDirectory() as tmp:
            objects = []
            for i, rel in enumerate(inventory):
                src = root / rel
                obj = Path(tmp) / f'{i}.o'
                subprocess.run([cc,*[f for f in flags if f != '-no-pie'],'-c',str(src),'-o',str(obj)],check=True,timeout=60)
                objects.append(str(obj))
            binary = Path(tmp)/'integrated'
            subprocess.run([cc,*flags,'-DCS3_INTEGRATED_LAB',str(here/'guardian_bridge.c'),*objects,'-o',str(binary)],check=True,timeout=60)
            subprocess.run([str(binary)],check=True,timeout=60)
    def test_emulator_status(self):
        self.assertFalse(rpcs3_status()['hardware_validation'])

if __name__ == '__main__':
    print('LAB ONLY; RPCS3 execution and full operational integration are not validated.', flush=True)
    unittest.main(verbosity=2)
