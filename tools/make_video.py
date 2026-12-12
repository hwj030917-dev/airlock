import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from video_lib import ROOT, SHOTS, scene, card, compose

S = lambda n: os.path.join(SHOTS, n + '.png')

scenes = []
scenes.append(card(0, 5.5, 'AIRLOCK', 'Your agent never sees the name. You still get it back.',
                   'GENHACKS 2026  ·  AI, AGENTS & SECURITY', bg='0x0b0f14', fg='0xE9F1F8', accent='0x6EE7B7'))
scenes.append(scene(1, S('a0'), 10.0,
    'The ticket you were about to paste. Six identifiers, checksum-verified, in your browser.'))
scenes.append(scene(2, S('a1'), 12.0,
    'The airlock: one consistent token per value, policy per type, re-scanned before anything leaves.'))
scenes.append(scene(3, S('a2'), 11.0,
    'The agent answers in tokens. The real values come back on your side — never on its.'))
scenes.append(scene(4, S('a3'), 9.5,
    'Every send is a hash chain: entry n commits to entry n-1, so history cannot be edited quietly.'))
scenes.append(scene(5, S('a4'), 8.0,
    'Tamper with a single entry and the chain breaks. The tool proves it on screen.'))
scenes.append(scene(6, S('a5'), 12.0,
    'And it publishes its own error rate: precision 0.95, recall 0.92, zero leaks after redaction.'))
scenes.append(card(7, 4.5, 'Airlock', 'github.com/hwj030917-dev/airlock',
                   'No server, no key, no network — every document synthetic',
                   bg='0x0b0f14', fg='0xE9F1F8', accent='0x6EE7B7'))

compose(scenes, 'demo.mp4')
