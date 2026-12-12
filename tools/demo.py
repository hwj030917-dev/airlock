"""Capture Airlock's demo video frames from the live page."""
import os, sys, subprocess, time
os.environ.setdefault('LD_LIBRARY_PATH', '/workspace/.sysroot/usr/lib/x86_64-linux-gnu')
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'shots')
PORT = 8772
os.makedirs(OUT, exist_ok=True)


def main():
    srv = subprocess.Popen([sys.executable, '-m', 'http.server', str(PORT)], cwd=ROOT,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    try:
        with sync_playwright() as pw:
            b = pw.chromium.launch()
            pg = b.new_page(viewport={'width': 1440, 'height': 940}, device_scale_factor=2)
            pg.goto(f'http://localhost:{PORT}/index.html')
            pg.wait_for_selector('#samples')
            pg.wait_for_timeout(300)
            pg.evaluate("window.scrollTo(0, 150)")
            pg.wait_for_timeout(200)
            pg.screenshot(path=f'{OUT}/a0.png')

            pg.click('#to-airlock')
            pg.wait_for_selector('#payload')
            pg.wait_for_timeout(300)
            pg.evaluate("window.scrollTo(0, 90)")
            pg.screenshot(path=f'{OUT}/a1.png')

            pg.click('#send')
            pg.wait_for_selector('#restore')
            pg.click('#restore')
            pg.wait_for_selector('#restored')
            pg.wait_for_timeout(400)
            pg.evaluate("window.scrollTo(0, 120)")
            pg.screenshot(path=f'{OUT}/a2.png')

            pg.click('.tab[data-view=ledger]')
            pg.click('#verify')
            pg.wait_for_selector('.verify-ok')
            pg.wait_for_timeout(300)
            pg.screenshot(path=f'{OUT}/a3.png')
            pg.click('#tamper')
            pg.wait_for_timeout(300)
            pg.screenshot(path=f'{OUT}/a4.png')

            pg.click('.tab[data-view=score]')
            pg.wait_for_selector('#view-score table')
            pg.wait_for_timeout(400)
            pg.evaluate("window.scrollTo(0, 130)")
            pg.screenshot(path=f'{OUT}/a5.png')
            print('frames ok')
            b.close()
    finally:
        srv.terminate()


main()
