"""Build an ARM64 KSU release using a closed file list. Run with Python >= 3.10."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
REPO = 'MX703DR/Network-Chain-Guard'
FILES = """
module.prop customize.sh service.sh uninstall.sh skip_mount initrc/network-chain.rc
bin/app-policy bin/bridge bin/box_adguard_bridge.sh bin/box_app_adguard_coexist.sh
bin/box-coexist.js bin/bridge-provider.sh bin/init-entry.sh bin/listener-guard.sh
bin/policy.sh bin/prepare-box.sh bin/reload-dns.sh bin/stop.sh bin/supervisor.sh
bin/transport.sh bin/vpn-coexist.sh bin/vpn-dns-profiles bin/webui.sh
webroot/index.html webroot/app.js webroot/model.js webroot/view.js webroot/style.css
""".split()


def build(out):
    prop = dict(line.split('=', 1) for line in (ROOT / 'module.prop').read_text('utf-8').splitlines() if line)
    version, code = prop['version'], int(prop['versionCode'])
    if not re.fullmatch(r'\d+\.\d+\.\d+', version) or code < 1:
        raise ValueError('Invalid version')
    raw = 'https://raw.githubusercontent.com/' + REPO
    if prop['updateJson'] != raw + '/main/update.json':
        raise ValueError('Unexpected update URL')
    name = f'Network-Chain-Guard-{version}.zip'
    release = f'https://github.com/{REPO}/releases/download/v{version}'
    manifest = dict(version=version, versionCode=code, zipUrl=f'{release}/{name}',
                    changelog=f'{raw}/v{version}/CHANGELOG.md')
    env = dict(os.environ, GOOS='linux', GOARCH='arm64', GOARM64='v8.0',
               CGO_ENABLED='0', GOWORK='off', GOFLAGS='')
    for target in ('app-policy', 'bridge'):
        subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-ldflags=-s -w -buildid=',
                        '-o', 'bin/' + target, './src/' + target], cwd=ROOT, env=env, check=True)
    payload = {}
    for path in sorted(FILES):
        source = ROOT / path
        if source.is_symlink() or source.resolve() != source or not source.is_file():
            raise ValueError('Invalid input ' + path)
        data = source.read_bytes()
        if path in ('bin/bridge', 'bin/app-policy'):
            if not data.startswith(b'\x7fELF') or data[18:20] != b'\xb7\x00':
                raise ValueError('Not ARM64 ELF')
        else:
            data = data.decode('utf-8').replace('\r\n', '\n').encode()
            # Release scripts must not select policy by hardware or pin an
            # external DNS service. Private files never enter the allowlist.
            if re.search(rb'\bro\.(?:product|boot|build|hardware)\.', data):
                raise ValueError('Hardware selector in ' + path)
            if path.startswith('bin/') and re.search(rb'https?://[^/\s]+/dns-query', data):
                raise ValueError('External resolver preset in ' + path)
        if path == 'bin/vpn-dns-profiles' and any(
                row and not row.startswith(b'#') for row in data.splitlines()):
            raise ValueError('Private DNS overrides must stay on device')
        payload[path] = data
    out.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out / name, 'w') as archive:
        for path, data in payload.items():
            item = zipfile.ZipInfo(path, (2020, 1, 1, 0, 0, 0))
            item.create_system = 3
            mode = 0o755 if path.endswith('.sh') or path in ('bin/app-policy', 'bin/bridge') else 0o644
            item.external_attr = (0o100000 | mode) << 16
            archive.writestr(item, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    digest = hashlib.sha256((out / name).read_bytes()).hexdigest()
    (out / (name + '.sha256')).write_text(f'{digest}  {name}\n', encoding='ascii', newline='\n')
    (ROOT / 'update.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(name, len(payload), 'files', digest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, default=ROOT / 'dist')
    build(parser.parse_args().out)
