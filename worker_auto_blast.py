#!/usr/bin/env python3
"""SKBLAST auto-blast worker.

Sends queued runs through the existing WhatsApp gateway (/send), one recipient
at a time, with a configurable delay and a hard target. Run this as a separate
long-lived process (Render Background Worker), not inside the web request.
"""
import time
import traceback
import urllib.error
from datetime import datetime, timezone, timedelta

import app as core


ACTIVE_STATUSES = ('queued', 'running')


def now_dt():
    return datetime.now(timezone.utc)


def iso(dt=None):
    return (dt or now_dt()).isoformat(timespec='seconds')


def parse(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def set_run(run_id, **fields):
    if not fields:
        return
    assignments = ', '.join(f'{k}=?' for k in fields)
    with core.connect() as conn:
        conn.execute(core.sql(f'UPDATE auto_blast_runs SET {assignments} WHERE id=?'), list(fields.values()) + [run_id])
        conn.commit()


def touch_worker():
    with core.connect() as conn:
        conn.execute(core.sql(
            'INSERT INTO auto_blast_worker (id,last_seen) VALUES (1,?) '
            'ON CONFLICT (id) DO UPDATE SET last_seen=excluded.last_seen'
        ), (core.now(),))
        conn.commit()


def add_counts(run_id, sent=0, failed=0, uncertain=0):
    if not (sent or failed or uncertain):
        return
    with core.connect() as conn:
        conn.execute(core.sql(
            'UPDATE auto_blast_runs SET sent_count=sent_count+?, '
            'failed_count=failed_count+?, uncertain_count=uncertain_count+? WHERE id=?'
        ), (sent, failed, uncertain, run_id))
        conn.commit()


def mark_contact(run_id, contact_id, status, error=None, provider_id=None):
    with core.connect() as conn:
        conn.execute(core.sql(
            'UPDATE auto_blast_recipients SET status=?, provider_id=COALESCE(?,provider_id), '
            'error=?, updated_at=? WHERE run_id=? AND contact_id=?'
        ), (status, provider_id, error, core.now(), run_id, contact_id))
        conn.commit()


def set_cooldown(user_id, timestamp):
    with core.connect() as conn:
        conn.execute(core.sql(
            'INSERT INTO reviewed_send_limits (user_id,next_allowed_at,request_key) '
            'VALUES (?,?,NULL) ON CONFLICT (user_id) DO UPDATE '
            'SET next_allowed_at=excluded.next_allowed_at, request_key=NULL'
        ), (user_id, timestamp))
        conn.commit()


def claim_contact(run):
    with core.connect() as conn:
        row = conn.execute(core.sql(
            'SELECT c.* FROM contacts c '
            'WHERE c.tariff_id=? AND c.opted_in=1 AND c.opted_out=0 '
            'AND TRIM(COALESCE(c.source,\'\'))<>\'\' '
            'AND NOT EXISTS ('
                        ' SELECT 1 FROM auto_blast_recipients r '
                        ' WHERE r.run_id=? AND r.contact_id=c.id '
                        " AND r.status IN ('sending','submitted','uncertain','failed')"
                        ') '
                        'AND NOT EXISTS ('
                        ' SELECT 1 FROM reviewed_send_requests sr '
                        ' WHERE sr.contact_id=c.id AND sr.campaign_id=? AND sr.status<>\'rejected\''
                        ') '
                        'AND NOT EXISTS ('
                        ' SELECT 1 FROM auto_blast_recipients r2 '
                        ' JOIN auto_blast_runs r3 ON r3.id=r2.run_id '
                        ' WHERE r2.contact_id=c.id AND r3.campaign_id=? '
                        " AND r2.status IN ('sending','submitted','uncertain','failed')"
                        ') '
                        'ORDER BY c.id LIMIT 1'
                    ), (run['tariff_id'], run['id'], run['campaign_id'], run['campaign_id'])).fetchone()
        if not row:
            return None
        cur = conn.execute(core.sql(
            'INSERT INTO auto_blast_recipients '
            '(run_id,contact_id,status,attempts,created_at,updated_at) '
            "VALUES (?,?,'sending',1,?,?) ON CONFLICT (run_id,contact_id) DO NOTHING"
        ), (run['id'], row['id'], core.now(), core.now()))
        if cur.rowcount != 1:
            conn.rollback()
            return 'retry'
        conn.commit()
        return dict(row)


def current_campaign(tariff_id):
    return core.query(
        'SELECT cmp.id AS campaign_id, cmp.message, t.fee '
        'FROM tariffs t JOIN campaigns cmp ON cmp.id=t.campaign_id '
        'WHERE t.id=? AND t.active=1 AND cmp.status=\'active\'',
        (tariff_id,), True
    )


def other_active_run(run):
    return core.query(
        'SELECT id FROM auto_blast_runs WHERE user_id=? AND id<>? '
        "AND status IN ('queued','running') ORDER BY id LIMIT 1",
        (run['user_id'], run['id']), True
    )


def complete_run(run_id, reason=''):
    set_run(run_id, status='completed', finished_at=core.now(),
            paused_reason=None, last_error=reason or None)


def pause_run(run_id, reason, error=''):
    set_run(run_id, status='paused', paused_at=core.now(),
            paused_reason=reason, last_error=error or None, next_attempt_at=None)


def recover_stale():
    """Mark sends interrupted by a worker restart as uncertain and pause their runs."""
    cutoff = iso(now_dt() - timedelta(minutes=10))
    with core.connect() as conn:
        rows = conn.execute(core.sql(
            "SELECT id,run_id FROM auto_blast_recipients "
            "WHERE status='sending' AND updated_at<?"
        ), (cutoff,)).fetchall()
        for row in rows:
            conn.execute(core.sql(
                'UPDATE auto_blast_recipients SET status=\'uncertain\', '
                "error='Worker berhenti saat mengirim; dicek manual.', updated_at=? WHERE id=?"
            ), (core.now(), row['id']))
            conn.execute(core.sql(
                'UPDATE auto_blast_runs SET status=\'paused\', paused_at=?, '
                "paused_reason='worker_restart', last_error=? "
                "WHERE id=? AND status IN ('queued','running')"
            ), (core.now(), 'Sending status uncertain after worker restart.', row['run_id']))
        conn.commit()


def process_run(run, force=False):
    run_id = int(run['id'])
    if run['status'] in ('completed', 'stopped', 'paused'):
        return
    sent = int(run['sent_count'] or 0)
    if sent >= int(run['target_count']):
        complete_run(run_id, 'Target tercapai.')
        return
    next_at = parse(run.get('next_attempt_at'))
    if not force and next_at and next_at > now_dt():
        return
    if other_active_run(run):
        set_run(run_id, next_attempt_at=iso(now_dt() + timedelta(seconds=30)))
        return

    state = core.gateway('GET', f"/session/{run['session_id']}", allow_error=True)
    if not isinstance(state, dict) or state.get('status') != 'ready':
        wait = min(60, max(30, int(run['delay_seconds'])))
        status = state.get('status') if isinstance(state, dict) else state
        set_run(run_id, next_attempt_at=iso(now_dt() + timedelta(seconds=wait)),
                last_error=f'WhatsApp belum siap: {status}')
        return

    limit = core.query('SELECT next_allowed_at FROM reviewed_send_limits WHERE user_id=?',
                       (run['user_id'],), True)
    if not force and limit and parse(limit.get('next_allowed_at')) and parse(limit['next_allowed_at']) > now_dt():
        set_run(run_id, next_attempt_at=limit['next_allowed_at'])
        return

    claimed = claim_contact(run)
    if claimed == 'retry':
        set_run(run_id, next_attempt_at=iso(now_dt() + timedelta(seconds=2)))
        return
    if claimed is None:
        complete_run(run_id, 'Tidak ada kontak yang memenuhi syarat.')
        return

    campaign = current_campaign(run['tariff_id'])
    owner = core.query('SELECT consent FROM senders WHERE user_id=?', (run['user_id'],), True)
    if not campaign or not owner or not owner['consent']:
        pause_run(run_id, 'campaign_or_sender_inactive', 'Kampanye/izin sender berubah.')
        return
    if not str(campaign['message']).strip() or len(campaign['message']) > 2000:
        pause_run(run_id, 'invalid_message', 'Isi kampanye tidak valid.')
        return
    if (claimed['opted_in'] != 1 or claimed['opted_out']
            or not str(claimed.get('source') or '').strip()
            or claimed['tariff_id'] != run['tariff_id']):
        mark_contact(run_id, claimed['id'], 'failed', 'Kontak tidak memenuhi syarat.')
        add_counts(run_id, failed=1)
        set_run(run_id, next_attempt_at=iso(now_dt() + timedelta(seconds=int(run['delay_seconds']))))
        return

    try:
        result = core.gateway('POST', '/send', {
            'user_id': run['session_id'],
            'phone': claimed['phone'],
            'message': campaign['message'],
        })
    except urllib.error.HTTPError as exc:
        if exc.code in (400, 401, 409):
            mark_contact(run_id, claimed['id'], 'failed', f'Gateway menolak (HTTP {exc.code}).')
            add_counts(run_id, failed=1)
            set_run(run_id, next_attempt_at=iso(now_dt() + timedelta(seconds=int(run['delay_seconds']))))
            return
        mark_contact(run_id, claimed['id'], 'uncertain', f'Gateway HTTP {exc.code}; hasil tidak pasti.')
        pause_run(run_id, f'gateway_http_{exc.code}', 'Hasil pengiriman tidak pasti; jangan kirim ulang.')
        return
    except Exception as exc:
        mark_contact(run_id, claimed['id'], 'uncertain', str(exc)[:500])
        pause_run(run_id, 'gateway_unavailable', 'Gateway tidak merespons; hasil tidak pasti.')
        return

    if not isinstance(result, dict):
        mark_contact(run_id, claimed['id'], 'uncertain', 'Respons gateway bukan objek.')
        pause_run(run_id, 'gateway_invalid_response', 'Respons gateway tidak valid.')
        return

    status = str(result.get('status') or '')
    provider_id = result.get('message_id') if isinstance(result.get('message_id'), str) else None
    if status == 'submitted' and provider_id and 1 <= len(provider_id) <= 255:
        try:
            with core.connect() as conn:
                conn.execute(core.sql(
                    'INSERT INTO deliveries '
                    '(contact_id,sender_id,message,status,fee,created_at,provider_id) '
                    'VALUES (?,?,?,?,?,?,?)'
                ), (claimed['id'], run['user_id'], campaign['message'], 'submitted',
                    int(run['fee']), core.now(), provider_id))
                conn.execute(core.sql(
                    'UPDATE auto_blast_recipients SET status=\'submitted\', provider_id=?, '
                    'error=NULL, updated_at=? WHERE run_id=? AND contact_id=?'
                ), (provider_id, core.now(), run_id, claimed['id']))
                next_at = iso(now_dt() + timedelta(seconds=int(run['delay_seconds'])))
                conn.execute(core.sql(
                    'UPDATE auto_blast_runs SET sent_count=sent_count+1, '
                    'next_attempt_at=?, last_error=NULL WHERE id=?'
                ), (next_at, run_id))
                conn.execute(core.sql(
                    'INSERT INTO reviewed_send_limits (user_id,next_allowed_at,request_key) '
                    'VALUES (?,? ,NULL) ON CONFLICT (user_id) DO UPDATE '
                    'SET next_allowed_at=excluded.next_allowed_at, request_key=NULL'
                ), (run['user_id'], next_at))
                conn.commit()
            try:
                core.reconcile_ack(provider_id)
            except Exception:
                core.app.logger.exception('Auto-blast ACK reconciliation failed')
            if sent + 1 >= int(run['target_count']):
                complete_run(run_id, 'Target tercapai.')
            return
        except Exception as exc:
            core.app.logger.exception('Auto-blast recording failed')
            mark_contact(run_id, claimed['id'], 'uncertain',
                         f'Gateway menerima, tetapi pencatatan gagal: {exc}')
            pause_run(run_id, 'record_failed',
                     'Gateway menerima pesan, tetapi pencatatan gagal. Jangan kirim ulang.')
            return

    if status in ('rejected', 'invalid', 'failed', 'error'):
        mark_contact(run_id, claimed['id'], 'failed', f'Gateway menolak: {status}.')
        add_counts(run_id, failed=1)
        set_run(run_id, next_attempt_at=iso(now_dt() + timedelta(seconds=int(run['delay_seconds']))))
        return

    mark_contact(run_id, claimed['id'], 'uncertain', f'Status gateway tidak dikenal: {status[:200]}')
    pause_run(run_id, 'gateway_unknown_status', 'Status gateway tidak dikenal; jangan kirim ulang.')


def process_once(force=False):
    runs = core.query("SELECT * FROM auto_blast_runs WHERE status IN ('queued','running') ORDER BY id")
    for run in runs or []:
        if force or not run.get('next_attempt_at') or parse(run['next_attempt_at']) <= now_dt():
            process_run(run, force=force)
            return int(run['id'])
    return None


def main():
    print('SKBLAST auto-blast worker starting...', flush=True)
    recover_stale()
    while True:
        try:
            touch_worker()
            run_id = process_once()
            if run_id:
                print(f'processed auto-blast run {run_id}', flush=True)
        except Exception:
            core.app.logger.exception('auto-blast worker loop error')
        time.sleep(2)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('auto-blast worker stopped', flush=True)