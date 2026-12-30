import os
import re
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path


class AutoBlastWorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        os.environ['DATABASE_URL'] = ''
        os.environ['SQLITE_PATH'] = str(Path(cls.temp_dir.name) / 'auto-test.db')
        os.environ['ADMIN_USERNAME'] = 'auto-admin'
        os.environ['ADMIN_PASSWORD'] = 'test-password'
        os.environ['WA_GATEWAY_URL'] = 'http://127.0.0.1:1'
        os.environ['WA_GATEWAY_SECRET'] = 'test-secret'
        sys.modules.pop('app', None)
        sys.modules.pop('worker_auto_blast', None)
        import app as core
        import worker_auto_blast as worker
        cls.core = core
        cls.worker = worker

        core.query(
            'INSERT INTO users (id,username,password_hash,role,created_at,own_referral_code) '
            "VALUES (7001,'auto-worker','unused','worker',?, 'SKAUTO7001')",
            (core.now(),),
        )
        core.query(
            'INSERT INTO senders (user_id,display_name,phone,consent) VALUES (7001,?,?,1)',
            ('auto-worker', '+6281000000001'),
        )
        core.query(
            'INSERT INTO wa_sessions (id,user_id,label,phone,created_at) VALUES (7002,7001,?,?,?)',
            ('Test', '+6281000000001', core.now()),
        )
        core.query(
            'INSERT INTO wa_sessions (id,user_id,label,phone,created_at) VALUES (7003,7001,?,?,?)',
            ('Test 2', '+6281000000008', core.now()),
        )
        core.query(
            'INSERT INTO campaigns (id,title,message,created_by,created_at,status) '
            "VALUES (7001,'Test','Halo otomatis',1,?,'active')",
            (core.now(),),
        )
        core.query(
            'INSERT INTO tariffs (id,name,fee,active,campaign_id) VALUES (7001,?,?,1,7001)',
            ('Rp700', 700),
        )
        core.query(
            'INSERT INTO tariffs (id,name,fee,active,campaign_id) VALUES (7002,?,?,1,NULL)',
            ('Lain', 500),
        )
        contacts = [
            (7001, 'Aming', '+6281000000002', 1, 'Formulir', 0, 7001),
            (7002, 'Budi', '+6281000000003', 1, 'Formulir', 0, 7001),
            (7003, 'Cici', '+6281000000004', 1, 'Formulir', 0, 7001),
            (7004, 'Dodi', '+6281000000005', 1, 'Formulir', 1, 7001),
            (7005, 'Ekon', '+6281000000006', 1, '', 0, 7001),
            (7006, 'Fais', '+6281000000007', 1, 'Formulir', 0, 7002),
        ]
        for row in contacts:
            core.query(
                'INSERT INTO contacts (id,name,phone,opted_in,source,opted_out,tariff_id) '
                'VALUES (?,?,?,?,?,?,?)',
                row,
            )
        core.query(
            'INSERT INTO auto_blast_runs '
            '(user_id,session_id,tariff_id,campaign_id,message,fee,target_count,delay_seconds,status,created_at) '
            "VALUES (7001,7002,7001,7001,'Halo otomatis',700,3,60,'queued',?)",
            (core.now(),),
        )
        cls.run_id = core.query('SELECT id FROM auto_blast_runs ORDER BY id DESC LIMIT 1', (), True)['id']

        calls = []

        def fake_gateway(method, path, payload=None, allow_error=False):
            if path.startswith('/session/'):
                return {'status': 'ready'}
            calls.append(payload['phone'])
            if payload['phone'].endswith('0003'):
                raise urllib.error.HTTPError(path, 400, 'Bad Request', None, None)
            return {'status': 'submitted', 'message_id': 'mid_' + payload['phone']}

        worker.core.gateway = fake_gateway
        cls.calls = calls

    @classmethod
    def tearDownClass(cls):
        cls.worker = None
        cls.core = None
        sys.modules.pop('app', None)
        sys.modules.pop('worker_auto_blast', None)
        import gc
        gc.collect()
        try:
            cls.temp_dir.cleanup()
        except OSError:
            pass

    def test_worker_sends_target_skips_definite_failure_and_stops_at_exhaustion(self):
        self.worker.recover_stale()
        for _ in range(20):
            self.worker.process_once(force=True)
            run = self.core.query('SELECT * FROM auto_blast_runs WHERE id=?', (self.run_id,), True)
            if run['status'] == 'completed':
                break
        run = self.core.query('SELECT * FROM auto_blast_runs WHERE id=?', (self.run_id,), True)
        self.assertEqual(run['status'], 'completed')
        self.assertEqual(run['sent_count'], 2)
        self.assertEqual(run['failed_count'], 1)
        self.assertEqual(run['uncertain_count'], 0)
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(
            [r['status'] for r in self.core.query(
                'SELECT status FROM auto_blast_recipients WHERE run_id=? ORDER BY id',
                (self.run_id,)
            )],
            ['submitted', 'failed', 'submitted'],
        )
        self.assertEqual(
            self.core.query('SELECT COUNT(*) AS n FROM deliveries WHERE sender_id=7001', (), True)['n'], 2
        )

    def test_auto_blast_page_requires_worker_login(self):
        client = self.core.app.test_client()
        with client.session_transaction() as sess:
            sess.clear()
            sess['uid'] = 7001
            sess['role'] = 'worker'
            sess['ui_lang'] = 'id'
        response = client.get('/auto-blast')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('Blast Otomatis', html)
        self.assertIn('Start Blast', html)

    def test_route_creates_and_controls_run(self):
        client = self.core.app.test_client()
        with client.session_transaction() as sess:
            sess.clear()
            sess['uid'] = 7001
            sess['role'] = 'worker'
            sess['ui_lang'] = 'id'
        page = client.get('/auto-blast').get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        response = client.post('/auto-blast', data={
            'csrf_token': token, 'session_id': '7003', 'tariff_id': '7001',
            'target_count': '2', 'send_delay': '60',
        })
        self.assertEqual(response.status_code, 302)
        location = response.headers['Location']
        run_id = int(location.rsplit('/', 1)[-1])
        self.assertIn(f'Blast Otomatis #{run_id}', client.get(location).get_data(as_text=True))
        for action, expected in (('pause', 'paused'), ('resume', 'running'), ('stop', 'stopped')):
            response = client.post(f'/auto-blast/{run_id}/control', data={'csrf_token': token, 'action': action})
            self.assertEqual(response.status_code, 302)
            run = self.core.query('SELECT status FROM auto_blast_runs WHERE id=?', (run_id,), True)
            self.assertEqual(run['status'], expected)

    def test_pair_code_route_returns_code(self):
        client = self.core.app.test_client()
        with client.session_transaction() as sess:
            sess.clear()
            sess['uid'] = 7001
            sess['role'] = 'worker'
            sess['ui_lang'] = 'id'
        page = client.get('/auto-blast').get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        sender_page = client.get('/sender').get_data(as_text=True)
        self.assertIn('Kode Pairing', sender_page)
        self.assertIn('wa-pair-form-7002', sender_page)
        original_gateway = self.core.gateway

        def fake_gateway(method, path, payload=None, allow_error=False):
            if path.startswith('/pair/7002'):
                return {'status': 'pair_code_ready', 'code': '123456', 'timeout_seconds': 60}
            if path.startswith('/session/7002'):
                return {'status': 'initializing'}
            return original_gateway(method, path, payload, allow_error)

        self.core.gateway = fake_gateway
        try:
            response = client.post('/wa/pair/7002', data={
                'csrf_token': token, 'phone': '+6281234567890',
            })
            self.assertEqual(response.status_code, 200)
            data = response.get_json()
            self.assertEqual(data['status'], 'pair_code_ready')
            self.assertEqual(data['code'], '123456')
            self.assertEqual(data['timeout_seconds'], 60)
        finally:
            self.core.gateway = original_gateway

    def test_admin_cannot_open_auto_blast(self):
        client = self.core.app.test_client()
        with client.session_transaction() as sess:
            sess.clear()
            sess['uid'] = 1
            sess['role'] = 'admin'
        self.assertEqual(client.get('/auto-blast').status_code, 403)

    def test_sender_page_has_connect_modal_and_tariff_order(self):
        client = self.core.app.test_client()
        with client.session_transaction() as sess:
            sess.clear()
            sess['uid'] = 7001
            sess['role'] = 'worker'
            sess['ui_lang'] = 'id'
        page = client.get('/sender').get_data(as_text=True)
        self.assertIn('id="wa-modal"', page)
        self.assertIn('Pilih Metode Tautan', page)
        self.assertIn('id="wa-modal-create-form"', page)
        self.assertIn('id="wa-modal-pair-form"', page)
        self.assertIn('id="wa-add-device"', page)
        self.assertNotIn('value="add"', page)
        self.assertNotIn('device-owner-card', page)
        self.assertNotIn('Nomor WhatsApp Utama<input', page)
        self.assertIn('name="consent"', page)
        self.assertLess(page.index('id="wa-modal"'), len(page))
        self.assertLess(page.index('Daftar perangkat'), page.index('Pilih tarif'))

    def test_wa_sessions_consent_without_owner_number(self):
        client = self.core.app.test_client()
        with client.session_transaction() as sess:
            sess.clear()
            sess['uid'] = 7001
            sess['role'] = 'worker'
            sess['ui_lang'] = 'id'
        self.core.query('UPDATE senders SET consent=0, phone=NULL WHERE user_id=7001')
        page = client.get('/sender').get_data(as_text=True)
        self.assertIn('id="wa-add-device"', page)
        self.assertNotIn('device-owner-card', page)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        response = client.post('/wa/sessions', data={
            'csrf_token': token, 'label': 'Tanpa Nomor', 'method': 'qr', 'consent': '1',
        })
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data['ok'])
        row = self.core.query('SELECT consent,phone FROM senders WHERE user_id=7001', (), True)
        self.assertEqual(row['consent'], 1)
        self.assertIsNone(row['phone'])
        session = self.core.query('SELECT id FROM wa_sessions WHERE user_id=7001 AND label=?', ('Tanpa Nomor',), True)
        self.assertIsNotNone(session)

    def test_wa_sessions_create_and_validate(self):
        client = self.core.app.test_client()
        with client.session_transaction() as sess:
            sess.clear()
            sess['uid'] = 7001
            sess['role'] = 'worker'
            sess['ui_lang'] = 'id'
        page = client.get('/sender').get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        qr = client.post('/wa/sessions', data={
            'csrf_token': token, 'label': 'Modal QR', 'method': 'qr',
        })
        self.assertEqual(qr.status_code, 200)
        qr_data = qr.get_json()
        self.assertTrue(qr_data['ok'])
        self.assertTrue(str(qr_data['id']).isdigit())
        pair = client.post('/wa/sessions', data={
            'csrf_token': token, 'label': 'Modal Code', 'phone': '+6281234567890',
            'method': 'code',
        })
        self.assertEqual(pair.status_code, 200)
        self.assertTrue(pair.get_json()['ok'])
        missing = client.post('/wa/sessions', data={
            'csrf_token': token, 'label': 'Modal No Phone', 'method': 'code',
        })
        self.assertEqual(missing.status_code, 400)
        self.assertIn('Nomor WhatsApp', missing.get_json()['error'])


if __name__ == '__main__':
    unittest.main()