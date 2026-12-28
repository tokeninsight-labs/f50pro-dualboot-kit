"""Exercise the installed scripts against three HTTPS names on one loopback listener."""
import gzip
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from provision_openwrt import cfgpull_conf
from test_uplink_user_assets import ASSET_DIR, _cfgpull_sandbox


HOSTS = ('one.example.test', 'two.example.test', 'three.example.test')
URLS = tuple('https://' + host for host in HOSTS)
CFG, SIG, ASSET, POST = 'uplink.json', 'uplink.json.sig', 'allow.gz', 'status'


@pytest.fixture
def origins(tmp_path):
    box = _cfgpull_sandbox(tmp_path, {})
    cfg, tools = box['cfg'], box['bin']
    for name in ('f50pro-cfgpull.sh', 'f50pro-report.sh', 'f50pro-sync.sh'):
        shutil.copy(ASSET_DIR / name, tools)
        (tools / name).chmod(0o755)
    key = os.urandom(32)
    signer = Ed25519PrivateKey.generate()
    (cfg / 'device.key').write_text(key.hex())
    (cfg / 'pubkey.usign').write_bytes(signer.public_key().public_bytes_raw())
    (cfg / 'cfgpull.conf').write_bytes(cfgpull_conf('sim', URLS[0], URLS[1:]))
    (cfg / 'enabled').write_text('0\n')
    (cfg / 'selected_exit').write_text('custom\n')

    def tool(name, script):
        path = tools / name
        path.write_text(script)
        path.chmod(0o755)

    if not shutil.which('flock'):
        tool('flock', '#!/usr/bin/env python3\nimport fcntl,sys\n'
             'fcntl.flock(int(sys.argv[-1]), fcntl.LOCK_EX | fcntl.LOCK_NB)\n')
    # Substitute only the usign file container. Verify the actual Ed25519 signature over the received bytes.
    tool('usign', '''#!/usr/bin/env python3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pathlib import Path
import sys
def read(flag): return Path(sys.argv[sys.argv.index(flag)+1]).read_bytes()
Ed25519PublicKey.from_public_bytes(read('-p')).verify(read('-x'), read('-m'))
''')
    tool('date', '#!/bin/sh\necho "$TEST_NOW"\n')
    tool('uplink', '#!/bin/sh\necho \'{"state":"down","enabled":false}\'\n')
    tls = tmp_path / 'tls'
    tls.write_text('[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN=' + HOSTS[0] +
                   '\n[ext]\nsubjectAltName=' + ','.join('DNS:' + name for name in HOSTS) + '\n')
    subprocess.run(['openssl', 'req', '-new', '-x509', '-nodes', '-newkey', 'rsa:2048', '-days', '1',
                    '-keyout', 'tls-secret', '-out', 'cert', '-config', tls], cwd=tmp_path, capture_output=True, check=True)
    hits, failures, bodies = [], {}, []
    raw = b'payload: []\n'
    payload = dict(device_id='sim', version=2, feature_allowed=False, exits=[], assets=[{
        'kind': 'rule-provider', 'role': 'allow', 'name': 'allow', 'rev': 1,
        'sha256': hashlib.sha256(raw).hexdigest(), 'path': '/v1/device/sim/assets/allow.gz'}])

    class Server(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            host, name = self.headers['Host'], Path(self.path).name
            idx = HOSTS.index(host) if host in HOSTS else -1
            conditional = self.headers.get('If-None-Match')
            hits.append((idx, name + ('?' if conditional else '')))
            if self.command == 'POST':
                bodies.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
            message = f"sim\n{self.headers['X-F50-Ts']}\n{self.path}".encode()
            if self.headers['X-F50-Device'] != 'sim' or self.headers['X-F50-Sig'] != hmac.digest(key, message, 'sha256').hex():
                return self.send_error(401)
            data = json.dumps(payload).encode()
            tag = '"' + hashlib.sha256(data).hexdigest()[:32] + '"'
            body = {CFG: data, SIG: signer.sign(data), ASSET: gzip.compress(raw), POST: b'{"ok":true}'}[name]
            failure = failures.get((idx, name))
            status = 304 if conditional == tag else 200
            if isinstance(failure, int):
                status = failure
            elif failure is not None:
                body = failure
            self.send_response(status)
            if status == 200:
                self.send_header('Content-Length', str(len(body)))
            if status == 302:
                self.send_header('Location', 'https://redirect.example.test/' + CFG)
            if name == CFG:
                self.send_header('ETag', tag)
            self.end_headers()
            if status == 200:
                self.wfile.write(body)

        do_POST = do_GET

    server = ThreadingHTTPServer(('127.0.0.1', 0), Server)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / 'cert', tmp_path / 'tls-secret')
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    # All names, even an unexpected one, stay on loopback. Never bypass peer verification.
    tool('curl', f'''#!/bin/sh
exec "{shutil.which('curl')}" -q --noproxy '*' --cacert "$CERT" --connect-to ::127.0.0.1:{server.server_port} "$@"
''')

    def run(command='fetch', ok=True, now=10000):
        hits.clear()
        target = 'f50pro-report.sh' if command == 'once' else 'f50pro-cfgpull.sh'
        env = dict(os.environ, PATH=f"{tools}:{Path(sys.executable).parent}:{os.environ['PATH']}",
                   F50PRO_UPLINK_CFG_DIR=str(cfg), F50PRO_UPLINK_STATE_DIR=str(box['state']),
                   F50PRO_UPLINK_BIN=str(tools / 'uplink'), F50PRO_UPLINK_NO_RELOAD='1',
                   F50PRO_CFGPULL_BIN=str(tools / 'f50pro-cfgpull.sh'), F50PRO_UPLINK_LOGGER='true',
                   CERT=str(tmp_path / 'cert'), TEST_NOW=str(now))
        result = subprocess.run([tools / target, command], env=env, capture_output=True, timeout=30)
        assert (result.returncode == 0) == ok, (hits, result.stderr)
        assert key.hex().encode() not in result.stdout + result.stderr
        assert (cfg / 'enabled').read_text() == '0\n' and (cfg / 'selected_exit').read_text() == 'custom\n'
        return hits

    try:
        yield run, cfg, failures, payload, bodies
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_switch_and_return(origins):
    run, cfg, failures, payload, bodies = origins
    failures.update({(0, CFG): 503, (1, SIG): 502})
    assert run() == [(0, CFG), (1, CFG), (1, SIG), (2, CFG), (2, SIG), (2, ASSET), (2, POST)]
    assert run() == [(2, CFG + '?')]
    assert run('once') == [(2, POST)]
    assert bodies[-1]['asset_count'] == 1
    failures.clear()
    assert run('once', now=10301) == [(2, POST), (0, CFG), (0, SIG)]
    assert run('once', now=10400) == [(2, POST)]
    assert run('once', now=10602) == [(2, POST), (0, CFG), (0, SIG), (0, POST)]
    assert run(now=10603) == [(0, CFG + '?')]
    failures[0, POST] = 504
    assert run('once', now=10604) == [(0, POST), (1, CFG), (1, SIG), (1, POST)]
    assert run('once', now=10605) == [(1, POST)]
    # An address list change invalidates both the active origin and conditional requests.
    (cfg / 'cfgpull.conf').write_bytes(cfgpull_conf('sim', URLS[2], (URLS[2], URLS[2])))
    assert run() == [(2, CFG), (2, SIG)]
    failures[2, CFG] = 503
    assert run(ok=False) == [(2, CFG + '?')]


def test_asset_retry_and_full_outage(origins):
    run, cfg, failures, payload, bodies = origins
    failures[0, ASSET] = 503
    failures[1, POST] = 502
    assert run() == [(0, CFG), (0, SIG), (0, ASSET), (1, CFG), (1, SIG), (1, ASSET), (1, POST),
                     (2, CFG), (2, SIG), (2, ASSET), (2, POST)]
    assert all(not b['config_sha256'] for b in bodies)
    snapshot = {f: f.read_bytes() for f in cfg.rglob('*') if f.is_file()}
    payload.update(version=3, feature_allowed=True)
    payload['assets'][0]['rev'] = 2
    failures.clear()
    failures.update({(2, ASSET): 503, (0, CFG): 302, (1, CFG): 504})
    assert run(ok=False) == [(2, CFG+'?'), (2, SIG), (2, ASSET), (0, CFG), (1, CFG)]
    assert run('once', ok=False, now=10010) == []
    assert run(ok=False, now=10010) == []
    assert snapshot == {f: f.read_bytes() for f in cfg.rglob('*') if f.is_file()}
    failures.clear()
    assert run(now=10200) == [(2, CFG+'?'), (2, SIG), (2, ASSET)]
    assert (cfg / 'config_version').read_text().strip() == '3'


def test_tls_failure_probe_and_state_recovery(origins):
    run, cfg, failures, payload, bodies = origins
    state = cfg.parent / 'state'
    conf = cfg / 'cfgpull.conf'
    # The local TLS certificate deliberately does not cover this candidate.
    conf.write_bytes(cfgpull_conf('sim', 'https://unknown.example.test', URLS[1:]))
    assert run() == [(1, CFG), (1, SIG), (1, ASSET), (1, POST)]
    last = (state / 'f50pro-cfgpull.state').read_bytes()
    assert run('once', now=10302) == [(1, POST)]
    assert (state / 'f50pro-cfgpull.state').read_bytes() == last
    conf.write_bytes(cfgpull_conf('sim', URLS[0], URLS[1:]))
    assert run() == [(0, CFG), (0, SIG)]
    import fcntl
    with (state / 'f50pro-cfgpull.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert run(ok=False) == []
    route = state / 'f50pro-origin.state'
    for field, bad in [(1, 'https://unknown.example.test'), (2, 'broken'), (4, 'not-listed'), (5, '-1'), (6, '99+2')]:
        fields = route.read_text().split()
        fields[field] = bad
        route.write_text(' '.join(fields) + '\n')
        assert run() == [(0, CFG), (0, SIG)]
    for key in ('CFGPULL_INSECURE', 'CFGPULL_ALLOW_UNSIGNED'):
        conf.write_bytes(cfgpull_conf('sim', URLS[0], URLS[1:]) + f'{key}=1\n'.encode())
        assert run(ok=False) == []


def test_report_failover_checks_reply_and_acks_changed_config(origins):
    run, cfg, failures, payload, bodies = origins
    run()
    payload['version'] += 1
    failures.update({(0, POST): 503, (1, POST): b'{"ok":false}'})
    assert run('once', ok=False) == [(0, POST), (1, CFG), (1, SIG), (1, POST)]
    assert (cfg / 'config_version').read_text().strip() == '2'
    failures.pop((1, POST))
    assert run('once') == [(0, POST), (1, CFG), (1, SIG), (1, POST), (1, POST)]
    assert bodies[-1]['config_sha256'] != bodies[-2]['config_sha256']
    assert (cfg / 'config_version').read_text().strip() == '3'


def test_confirmation_preserves_reported_boot_without_acting_on_tasks(origins):
    run, cfg, failures, _, bodies = origins
    report = cfg.parent / 'bin' / 'f50pro-report.sh'
    boot = cfg / 'boot-id'
    boot.write_text('test-boot\n')
    diag = cfg / 'diag'
    diag.write_text('#!/bin/sh\necho invoked > "$F50PRO_UPLINK_CFG_DIR/invoked"\n')
    diag.chmod(0o755)
    report.write_text(report.read_text().replace('/usr/libexec/f50diag', str(diag))
                      .replace('/proc/sys/kernel/random/boot_id', str(boot)))
    with (cfg / 'cfgpull.conf').open('a') as f:
        f.write('REPORT_DIAGNOSTICS=1\n')
    failures.update({(0, CFG): 503, (1, POST): b'{"ok":true,"remote":{}}'})
    run()
    assert run('once') == [(1, POST)]
    assert [body['remote_boot'] for body in bodies] == ['test-boot', 'test-boot']
    assert not (cfg / 'invoked').exists()


def test_no_rotation_on_auth_or_integrity_failures(origins):
    run, cfg, failures, payload, _ = origins
    for code in (400, 401, 403, 404, 429, 500):
        failures[0, CFG] = code
        assert run(ok=False) == [(0, CFG)]
    failures.clear()
    failures[0, POST] = 429
    assert run('once', ok=False) == [(0, POST)]
    failures.clear()
    failures[0, SIG] = b'invalid'
    assert run(ok=False) == [(0, CFG), (0, SIG)]
    failures.clear()
    failures[0, ASSET] = gzip.compress(b'incorrect')
    assert run(ok=False) == [(0, CFG), (0, SIG), (0, ASSET)]
    assert not (cfg / 'config.env').exists()
    failures.clear()
    run()
    failures[0, CFG] = 502
    for version in (1, 2):
        payload.update(version=version, feature_allowed=True)
        assert run(ok=False) == [(0, CFG+'?'), (1, CFG), (1, SIG)]
    assert (cfg / 'config_version').read_text().strip() == '2'
    for bad in ['http://two.example.test', 'https://user@two.example.test', 'https://two.example.test/path',
                'https://two.example.test:0', 'https://two.example.test?arg=1', 'https://two.example.test#hash']:
        (cfg / 'cfgpull.conf').write_text(f'CFGPULL_URL={URLS[0]}\nCFGPULL_BACKUP_URL_1={bad}\nCFGPULL_DEVICE_ID=sim\n')
        assert run(ok=False) == []
