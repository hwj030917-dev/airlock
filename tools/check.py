"""Headless smoke test + stills for Airlock.
Drives the real page: pick a sample, airlock it, send, restore, verify the
chain, run the tamper test, open the scorecard. Fails on console errors or
NaN/undefined leaking into the interface.
"""
import os, sys, json, subprocess, time
os.environ.setdefault('LD_LIBRARY_PATH', '/workspace/.sysroot/usr/lib/x86_64-linux-gnu')
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 8761
STILLS = '--stills' in sys.argv


def main():
    srv = subprocess.Popen([sys.executable, '-m', 'http.server', str(PORT)], cwd=ROOT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    errors = []
    try:
        with sync_playwright() as pw:
            b = pw.chromium.launch()
            pg = b.new_page(viewport={'width': 1440, 'height': 1000}, device_scale_factor=2)
            pg.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
            pg.on('pageerror', lambda e: errors.append(str(e)))
            pg.goto(f'http://localhost:{PORT}/index.html')
            pg.wait_for_selector('#samples')
            if STILLS:
                pg.screenshot(path=os.path.join(ROOT, 'docs', '01-detect.png'), full_page=True)

            findings = pg.query_selector_all('.finding')
            print('findings on first sample:', len(findings))
            assert len(findings) == 6, f'expected 6 findings, got {len(findings)}'

            pg.click('#to-airlock')
            pg.wait_for_selector('#payload')
            if STILLS:
                pg.screenshot(path=os.path.join(ROOT, 'docs', '02-airlock.png'), full_page=True)
            payload = pg.inner_text('#payload')
            print('payload preview:', payload[:120].replace('\n', ' | '))
            assert '[RRN_1]' in payload and '900101' not in payload, 'raw RRN survived'

            pg.click('#send')
            pg.wait_for_selector('#restore')
            if STILLS:
                pg.screenshot(path=os.path.join(ROOT, 'docs', '03-return.png'), full_page=True)
            pg.click('#restore')
            pg.wait_for_selector('#restored')
            restored = pg.inner_text('#restored')
            print('restored preview:', restored[:140].replace('\n', ' | '))
            assert '김서연' in restored and '123456-01-789012' in restored, 'restore failed'

            pg.click('.tab[data-view=ledger]')
            pg.click('#verify')
            pg.wait_for_selector('.verify-ok')
            ok = pg.inner_text('#verify-out')
            print('verify:', ok.strip())
            assert 'intact' in ok

            pg.click('#tamper')
            bad = pg.inner_text('#verify-out')
            print('tamper:', bad.strip())
            assert 'broken' in bad

            if STILLS:
                pg.screenshot(path=os.path.join(ROOT, 'docs', '04-ledger.png'), full_page=True)

            pg.click('.tab[data-view=score]')
            pg.wait_for_selector('#view-score table')
            stats = pg.inner_text('#view-score')
            print('scorecard head:', ' '.join(stats.split())[:260])
            if STILLS:
                pg.screenshot(path=os.path.join(ROOT, 'docs', '05-scorecard.png'), full_page=True)

            # Every sample must be scannable without blowing up.
            pg.click('.tab[data-view=doc]')
            ids = pg.eval_on_selector_all('.chip[data-id]', 'els => els.map(e => e.dataset.id)')
            for sid in ids:
                pg.click(f'.chip[data-id="{sid}"]')
                pg.wait_for_timeout(150)
                assert pg.query_selector('#doc-text') is not None, sid
            print('cycled', len(ids), 'samples')

            body = pg.inner_text('body')
            for bad_word in ('NaN', 'undefined', '[object Object]'):
                if bad_word in body:
                    errors.append(f'found "{bad_word}" on screen')
            b.close()
    finally:
        srv.terminate()

    print('--- CONSOLE ERRORS ---')
    print(json.dumps(errors, indent=1))
    if errors:
        sys.exit(1)
    print('OK: no console errors')


main()
