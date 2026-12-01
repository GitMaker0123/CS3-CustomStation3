# SPDX-License-Identifier: GPL-3.0-only
"""Host-only synthetic PS3 model; RPCS3 is an external optional dependency."""
from dataclasses import dataclass, replace
import shutil
import json

@dataclass(frozen=True)
class PS3:
    firmware: int = 490
    ram: int = 256 * 1024**2
    vram: int = 256 * 1024**2
    hdd: int = 118 * 10**9
    flash: str = 'NOR'
    used: int = 0
    powered: bool = True
    fault: str = ''

    def allocate(self, amount):
        if type(amount) is not int or amount < 0 or self.used + amount > self.hdd:
            raise ValueError('invalid allocation')
        return replace(self, used=self.used + amount)

    def inject(self, fault):
        if fault not in ('power', 'boot', 'flash', 'memory', 'unknown'):
            raise ValueError('invalid fault')
        return replace(self, fault=fault, powered=fault != 'power')

    def healthy(self):
        return self.powered and not self.fault and self.flash in ('NOR', 'NAND')

def rpcs3_status():
    path = shutil.which('rpcs3')
    return {'available': bool(path), 'path': path, 'executed': False,
            'hardware_validation': False}

def compare(reference, experimental):
    return {k: getattr(reference, k) == getattr(experimental, k)
            for k in ('ram', 'vram', 'hdd', 'flash', 'used')}

if __name__ == '__main__':
    ref = PS3()
    print(json.dumps({'model': 'synthetic', 'reference': ref.__dict__,
                      'comparison': compare(ref, replace(ref, firmware=493)),
                      'rpcs3': rpcs3_status()}, indent=2))

# Explicit opt-in: launch an external emulator with a user-supplied legal ELF.
def run_rpcs3(elf, timeout=60):
    from pathlib import Path
    import subprocess
    path = shutil.which('rpcs3')
    if not path:
        return {'executed': False, 'reason': 'RPCS3 unavailable'}
    target = Path(elf).resolve(strict=True)
    if not target.is_file() or target.suffix.lower() != '.elf':
        raise ValueError('Expected a legal local ELF test program')
    with target.open('rb') as stream:
        if stream.read(4) != b'\x7fELF':
            raise ValueError('Invalid ELF signature')
    try:
        result = subprocess.run([path, str(target)], timeout=timeout, check=False)
        return {'executed': True, 'returncode': result.returncode, 'hardware_validation': False}
    except subprocess.TimeoutExpired:
        return {'executed': True, 'timeout': True, 'hardware_validation': False}
