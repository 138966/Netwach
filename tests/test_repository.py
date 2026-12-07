import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('prepare_netwatch_test', ROOT / 'scripts/preparar_netwatch.py')
prepare_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare_module)


class PreparationTests(unittest.TestCase):
    def test_fresh_credentials_are_accepted_by_host_format_and_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            password = 'Prueba-local-para-setup-2026'
            created = prepare_module.prepare(path, 'operador', password)
            self.assertEqual(set(created), {'auth.json', 'bridge_auth.json', 'network_identity.json', 'config.json'})
            settings = json.loads((path / 'auth.json').read_text(encoding='utf-8'))
            self.assertEqual(settings['username'], 'operador')
            expected = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(settings['salt']), settings['iterations']).hex()
            self.assertEqual(settings['password_hash'], expected)
            self.assertNotIn(password, (path / 'auth.json').read_text())
            prepare_module.updater.validate_bridge_auth(path / 'bridge_auth.json')
            token = json.loads((path / 'bridge_auth.json').read_text())['token']
            self.assertGreaterEqual(len(token), 32)
            prepare_module.network.load_config(path / 'network_identity.json')
            (path / 'config.json').write_text('{"site":"Conservar sitio","tg_token":"","tg_chat":""}')
            inventory = path / 'devices_by_network.json'
            inventory.write_text('{"version":1,"profiles":{}}')
            before = {p.name: p.read_bytes() for p in path.iterdir()}
            self.assertEqual(prepare_module.prepare(path, 'otro_usuario'), [])
            self.assertEqual(before, {p.name: p.read_bytes() for p in path.iterdir()})
            if os.name == 'posix':
                self.assertEqual((path / 'auth.json').stat().st_mode & 0o777, 0o600)

    def test_bad_password_creates_no_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                prepare_module.prepare(directory, 'admin', 'corta')
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_invalid_existing_token_is_preserved_without_creating_auth(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            broken = b'{"version":1,"token":"invalido"}'
            (path / 'bridge_auth.json').write_bytes(broken)
            with self.assertRaises(ValueError):
                prepare_module.prepare(path, 'admin', 'Contrasena-local-valida')
            self.assertEqual((path / 'bridge_auth.json').read_bytes(), broken)
            self.assertFalse((path / 'auth.json').exists())

    def test_existing_inventory_and_database_are_not_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            for name in ('devices_by_network.json', 'port_alerts.sqlite3', 'devices.json'):
                (path / name).write_bytes(b'preservar datos existentes')
            prepare_module.prepare(path, 'admin', 'Contrasena-local-valida')
            for name in ('devices_by_network.json', 'port_alerts.sqlite3', 'devices.json'):
                self.assertEqual((path / name).read_bytes(), b'preservar datos existentes')


class DistributionTests(unittest.TestCase):
    def test_core_matches_release_manifest(self):
        package = ROOT / 'python'
        manifest = json.loads((package / 'VERSION_NETWATCH.json').read_text(encoding='utf-8'))
        for name, expected in manifest['files'].items():
            self.assertEqual(hashlib.sha256((package / name).read_bytes()).hexdigest(), expected, name)
        self.assertEqual(hashlib.sha256((package / 'actualizar_netwatch.py').read_bytes()).hexdigest(), manifest['installer_sha256'])

    def test_syntax_of_shipped_python(self):
        for folder in ('python', 'scripts', 'tests'):
            for path in (ROOT / folder).glob('*.py'):
                compile(path.read_text(encoding='utf-8'), str(path), 'exec')

    def test_private_files_are_absent_and_sample_is_blank(self):
        for name in ('config.json', 'auth.json', 'bridge_auth.json', 'devices_by_network.json', 'port_alerts.sqlite3'):
            self.assertFalse((ROOT / 'python' / name).exists(), name)
        example = json.loads((ROOT / 'python/config.example.json').read_text(encoding='utf-8'))
        self.assertEqual(example['tg_token'], '')
        self.assertEqual(example['tg_chat'], '')

    def test_documented_local_links_exist(self):
        import re
        for path in (ROOT / 'README.md', ROOT / 'docs/CREAR_ARCHIVOS.md'):
            for link in re.findall(r'\]\(([^)]+)\)', path.read_text(encoding='utf-8')):
                if not link.startswith(('https://', 'http://', '#')):
                    self.assertTrue((path.parent / link.split('#')[0]).is_file(), str(path) + ': ' + link)


if __name__ == '__main__':
    unittest.main()
