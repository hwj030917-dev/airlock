/* Airlock — detection, pseudonymisation, re-identification and the audit chain.
 *
 * Everything runs in the page. There is no fetch, no key, no model: the point is
 * that the sensitive text never has to leave the browser in order to be made
 * safe to leave the browser.
 */
(function (global) {
  'use strict';

  /* ------------------------------------------------------------ taxonomy */

  const TYPES = {
    RRN:          { label: 'Korean resident number', sev: 'critical', cat: 'identity', mask: 'token' },
    ARC:          { label: 'Foreign resident number', sev: 'critical', cat: 'identity', mask: 'token' },
    SSN:          { label: 'US social security number', sev: 'critical', cat: 'identity', mask: 'token' },
    CARD:         { label: 'Payment card number', sev: 'critical', cat: 'financial', mask: 'token' },
    ACCOUNT_KR:   { label: 'Korean bank account', sev: 'high', cat: 'financial', mask: 'token' },
    IBAN:         { label: 'IBAN', sev: 'high', cat: 'financial', mask: 'token' },
    BRN:          { label: 'Korean business number', sev: 'high', cat: 'business', mask: 'token' },
    EMAIL:        { label: 'Email address', sev: 'high', cat: 'contact', mask: 'token' },
    PHONE_KR:     { label: 'Korean phone number', sev: 'high', cat: 'contact', mask: 'token' },
    PHONE_INTL:   { label: 'International phone number', sev: 'high', cat: 'contact', mask: 'token' },
    ADDRESS_KR:   { label: 'Korean address', sev: 'high', cat: 'location', mask: 'token' },
    ADDRESS_US:   { label: 'US street address', sev: 'high', cat: 'location', mask: 'token' },
    PERSON_KR:    { label: 'Korean personal name', sev: 'high', cat: 'identity', mask: 'token' },
    PERSON_EN:    { label: 'Personal name', sev: 'high', cat: 'identity', mask: 'token' },
    DOB:          { label: 'Date of birth', sev: 'medium', cat: 'quasi', mask: 'token' },
    STUDENT_ID:   { label: 'Student ID', sev: 'high', cat: 'identity', mask: 'token' },
    MED_RECORD:   { label: 'Medical record number', sev: 'high', cat: 'health', mask: 'token' },
    IP_PRIVATE:   { label: 'Internal IP address', sev: 'medium', cat: 'infra', mask: 'token' },
    AWS_KEY:      { label: 'AWS access key id', sev: 'critical', cat: 'secret', mask: 'token' },
    AWS_SECRET:   { label: 'AWS secret key', sev: 'critical', cat: 'secret', mask: 'token' },
    JWT:          { label: 'JSON web token', sev: 'critical', cat: 'secret', mask: 'token' },
    SLACK_TOKEN:  { label: 'Slack token', seq: 'critical', sev: 'critical', cat: 'secret', mask: 'token' },
    PASSWORD:     { label: 'Password in plain text', sev: 'critical', cat: 'secret', mask: 'token' },
    PRIVATE_KEY:  { label: 'Private key block', sev: 'critical', cat: 'secret', mask: 'token' },
    GENERIC_SECRET: { label: 'High-entropy secret', sev: 'critical', cat: 'secret', mask: 'token' }
  };

  const SEV_ORDER = { critical: 3, high: 2, medium: 1 };

  /* ----------------------------------------------------------- normalise */

  // Full-width digits and zero-width characters are the two cheapest ways to
  // slip a number past a filter. Normalise, but keep a map back to the original
  // offsets so redaction still removes the right characters.
  function normalize(text) {
    let out = '';
    const map = [];
    let i = 0;
    const zW = /[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/;
    while (i < text.length) {
      let c = text[i];
      if (zW.test(c)) { i++; continue; }
      const code = c.charCodeAt(0);
      if (code >= 0xff01 && code <= 0xff5e) c = String.fromCharCode(code - 0xfee0);
      if (/\s/.test(c)) {
        let j = i;
        while (j < text.length && /\s/.test(text[j])) j++;
        const prevDigit = /\d/.test(out.slice(-1));
        const nextDigit = j < text.length && /\d/.test(text[j]);
        if (prevDigit && nextDigit) { i = j; continue; }
        c = ' ';
      }
      out += c;
      map.push(i);
      i++;
    }
    return { text: out, map };
  }

  /* ---------------------------------------------------------- validators */

  function luhn(digits) {
    let sum = 0;
    for (let i = 0; i < digits.length; i++) {
      let n = +digits[digits.length - 1 - i];
      if (i % 2 === 1) { n *= 2; if (n > 9) n -= 9; }
      sum += n;
    }
    return sum % 10 === 0;
  }

  function rrnValid(digits) {
    if (digits.length !== 13) return false;
    const w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
    let s = 0;
    for (let i = 0; i < 12; i++) s += +digits[i] * w[i];
    return (11 - (s % 11)) % 10 === +digits[12];
  }

  function brnValid(digits) {
    if (digits.length !== 10) return false;
    const w = [1, 3, 7, 1, 3, 7, 1, 3, 5];
    let s = 0;
    for (let i = 0; i < 9; i++) s += +digits[i] * w[i];
    s += Math.floor(+digits[8] * 5 / 10);
    return (10 - (s % 10)) % 10 === +digits[9];
  }

  function ibanValid(v) {
    const s = v.replace(/\s/g, '').toUpperCase();
    if (s.length < 15 || s.length > 34) return false;
    const re = s.slice(4) + s.slice(0, 4);
    let digits = '';
    for (const ch of re) {
      if (/\d/.test(ch)) digits += ch;
      else if (/[A-Z]/.test(ch)) digits += String(ch.charCodeAt(0) - 55);
      else return false;
    }
    let rem = 0;
    for (let i = 0; i < digits.length; i += 7) {
      rem = +(rem + digits.slice(i, i + 7)) % 97;
    }
    return rem === 1;
  }

  const BANKS = '국민|신한|우리|하나|농협|기업|산업|수협|대구|부산|경남|광주|전북|제주|카카오뱅크|토스뱅크|케이뱅크|IBK|SC제일|씨티';

  /* ----------------------------------------------------------- detectors */

  // Each detector returns spans in normalised coordinates. `why` is the sentence
  // shown to the user: they should be able to disagree with the tool.
  const DETECTORS = [
    { type: 'RRN', re: /\b\d{6}[\s-]{0,3}[1-8]\d{6}\b/g,
      check: (m) => rrnValid(m.replace(/\D/g, '')),
      why: 'Korean resident registration number — check digit valid.' },
    { type: 'BRN', re: /\b\d{3}-\d{2}-\d{5}\b/g,
      check: (m) => brnValid(m.replace(/\D/g, '')),
      why: 'Business registration number — check digit valid.' },
    { type: 'SSN', re: /\b\d{3}-\d{2}-\d{4}\b/g, why: 'US social security number pattern.' },
    { type: 'CARD', re: /\b(?:\d{4}[\s-]{0,3}){3}\d{3,4}\b/g,
      check: (m) => luhn(m.replace(/\D/g, '')),
      why: 'Payment card number — passes the Luhn check.' },
    { type: 'IBAN', re: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,
      check: (m) => ibanValid(m), why: 'IBAN — passes the mod-97 check.' },
    { type: 'ACCOUNT_KR', re: new RegExp('(?:' + BANKS + ')\\s*(?:은행|뱅크)?\\s*(\\d{3,6}-\\d{2,6}-\\d{4,8})', 'g'),
      group: 1, why: 'Bank account number named by its bank.' },
    { type: 'EMAIL', re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
      why: 'Email address.' },
    { type: 'PHONE_KR', re: /\b01[016789][-\s]?\d{3,4}[-\s]?\d{4}\b/g, why: 'Korean mobile number.' },
    { type: 'PHONE_KR', re: /\b0(?:2|[3-6][1-5])[-\s]?\d{3,4}[-\s]?\d{4}\b/g, why: 'Korean landline number.' },
    { type: 'PHONE_INTL', re: /\+\d{1,3}[-\s]?\(?\d{1,4}\)?[-\s]?\d{3,4}[-\s]?\d{4}\b/g, why: 'International phone number.' },
    { type: 'ADDRESS_KR', re: /(?:서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|전북|전남|경북|경남|제주)[^\n]{2,60}?(?:로|길|동|읍|면)\s?\d+(?:-\d+)?(?:[,\s]+\d+동)?(?:[,\s]+\d+호)?/g,
      why: 'Korean street address.' },
    { type: 'ADDRESS_US', re: /\b\d{1,5}\s+[A-Z][a-zA-Z]*(?:\s+[A-Z][a-zA-Z]*)*\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Way|Court|Ct|Place|Pl)\b(?:,\s*[A-Za-z0-9 .#-]{2,40})?/g,
      why: 'US street address.' },
    { type: 'PERSON_KR', re: /(?:성명|이름|고객명|환자|보호자|대표자|담당자|수신인|계약자|신청인|예금주)[ \t]*[:：][ \t]*([가-힣]{2,4})/g,
      group: 1, why: 'Korean name introduced by its role (patient, customer, representative…).',
      reject: (v) => /^(번호|이메일|연락처|전화|팩스|주소|계좌|성명|이름|고객|환자|보호자|대표자|담당자|수신인|계약자|신청인|예금주|사업자|등록)$/.test(v) },
    { type: 'PERSON_EN', re: /(?:Name|Advisor|Patient|Student|Attn|Signed)[ \t]*[:：][ \t]*((?:(?:Dr|Mr|Mrs|Ms)\.?[ \t]+)?[A-Z][a-z]+(?:[ \t]+[A-Z]\.)?(?:[ \t]+[A-Z][a-z]+)?)/g,
      group: 1, why: 'Name field.' },
    { type: 'PERSON_EN', re: /\b(?:Dr|Mr|Mrs|Ms)\.?[ \t]+([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+)?)/g,
      group: 1, why: 'Name with an honorific.' },
    { type: 'DOB', re: /(?:생년월일|Date of birth|DOB)\s*[:：]?\s*(\d{4}[-./]\d{1,2}[-./]\d{1,2})/gi,
      group: 1, why: 'Date of birth.' },
    { type: 'STUDENT_ID', re: /(?:학번|Student ID|Student No\.?)\s*[:：]?\s*([\d-]{5,16})/gi,
      group: 1, why: 'Student identifier.' },
    { type: 'MED_RECORD', re: /(?:환자\s*등록번호|환자번호|의무기록번호|MRN|Patient No\.?)\s*[:：]?\s*([\d-]{4,16})/gi,
      group: 1, why: 'Medical record identifier.' },
    { type: 'AWS_KEY', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, why: 'AWS access key id — live credential format.' },
    { type: 'AWS_SECRET', re: /(?:AWS_SECRET_ACCESS_KEY|SECRET_ACCESS_KEY|secret key)\s*[=:]\s*([A-Za-z0-9/+=]{32,45})/gi,
      group: 1, why: 'AWS secret access key.' },
    { type: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, why: 'JSON web token.' },
    { type: 'SLACK_TOKEN', re: /\bxox[abposr]-[A-Za-z0-9-]{8,}\b/g, why: 'Slack API token.' },
    { type: 'PRIVATE_KEY', re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g, why: 'Private key block.' },
    { type: 'PASSWORD', re: /(?:password|passwd|pwd|비밀번호)\s*[=:]\s*([^\s"'@]{3,40})/gi,
      group: 1, why: 'Password in plain text.' },
    { type: 'PASSWORD', re: /:\/\/[A-Za-z0-9._-]+:([^@\s/\[]{3,40})@/g,
      group: 1, why: 'Password embedded in a connection string.' },
    { type: 'IP_PRIVATE', re: /\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b/g,
      why: 'Internal IP address — infrastructure detail, not a secret, but it maps your network.' }
  ];

  // High-entropy strings that match no known format. Deliberately conservative:
  // 32+ chars of base64 with mixed case and digits.
  function entropyScan(text, taken) {
    const out = [];
    const re = /[A-Za-z0-9+/_-]{32,}={0,2}/g;
    let m;
    while ((m = re.exec(text))) {
      const s = m[0];
      if (taken.some((t) => m.index < t.end && m.index + s.length > t.start)) continue;
      const hasLower = /[a-z]/.test(s), hasUpper = /[A-Z]/.test(s), hasDigit = /\d/.test(s);
      if (!(hasLower && hasUpper && hasDigit)) continue;
      if (/^[a-z]+$/.test(s)) continue;
      // Shannon entropy over characters, bits per symbol
      const freq = {};
      for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
      let h = 0;
      for (const k in freq) { const p = freq[k] / s.length; h -= p * Math.log2(p); }
      if (h < 3.6) continue;
      out.push({ type: 'GENERIC_SECRET', start: m.index, end: m.index + s.length, entropy: h });
    }
    return out;
  }

  /* --------------------------------------------------------------- scan */

  function scan(text) {
    const norm = normalize(text);
    const found = [];
    const taken = [];

    DETECTORS.forEach((d) => {
      d.re.lastIndex = 0;
      let m;
      while ((m = d.re.exec(norm.text))) {
        let s = m.index, e = m.index + m[0].length;
        if (d.group != null) {
          const val = m[d.group];
          const at = m[0].lastIndexOf(val);
          s = m.index + at;
          e = s + val.length;
        }
        if (d.check && !d.check(norm.text.slice(s, e))) continue;
        if (d.reject && d.reject(norm.text.slice(s, e))) continue;
        if (s === e) continue;
        found.push({ type: d.type, start: s, end: e, why: d.why });
      }
    });

    found.forEach((f) => taken.push(f));
    entropyScan(norm.text, taken).forEach((f) => found.push({
      type: f.type, start: f.start, end: f.end,
      why: 'Unlabelled high-entropy string (' + f.entropy.toFixed(1) + ' bits/char) — most likely a key or token.'
    }));

    // Overlaps: keep the longest span, then the most severe.
    found.sort((a, b) => (b.end - b.start) - (a.end - a.start) ||
      (SEV_ORDER[TYPES[b.type].sev] || 0) - (SEV_ORDER[TYPES[a.type].sev] || 0));

    const kept = [];
    found.forEach((f) => {
      const clash = kept.some((k) => f.start < k.end && f.end > k.start);
      if (!clash) kept.push(f);
    });
    kept.sort((a, b) => a.start - b.start);

    return kept.map((f, i) => {
      const os = norm.map[f.start];
      const oe = norm.map[f.end - 1] + 1;
      const value = text.slice(os, oe);
      return {
        id: 'f' + i,
        type: f.type,
        label: (TYPES[f.type] || { label: f.type }).label,
        sev: (TYPES[f.type] || { sev: 'medium' }).sev,
        cat: (TYPES[f.type] || { cat: 'other' }).cat,
        start: os, end: oe, value, why: f.why
      };
    });
  }

  /* ------------------------------------------------------------- redact */

  // Consistent pseudonyms, not a blur: every occurrence of the same value gets
  // the same token, so the agent can still reason about "PERSON_1" across the
  // whole document. The mapping never leaves the browser.
  function redact(text, findings, opts) {
    const o = Object.assign({ include: null, style: 'token' }, opts || {});
    const active = findings.filter((f) => !o.include || o.include[f.type] !== false);
    const counters = {};
    const map = {};
    const tokens = [];

    let out = '';
    let cursor = 0;
    active.forEach((f) => {
      if (f.start < cursor) return;
      const key = f.type + ':' + f.value;
      if (!map[key]) {
        counters[f.type] = (counters[f.type] || 0) + 1;
        const token = '[' + f.type + '_' + counters[f.type] + ']';
        map[key] = token;
        tokens.push({ token, type: f.type, value: f.value });
      }
      out += text.slice(cursor, f.start) + map[key];
      cursor = f.end;
    });
    out += text.slice(cursor);

    const counts = {};
    active.forEach((f) => { counts[f.type] = (counts[f.type] || 0) + 1; });

    return {
      text: out,
      tokens,
      counts,
      removed: active.reduce((a, f) => a + (f.end - f.start), 0),
      findings: active
    };
  }

  function rehydrate(text, tokens) {
    let out = text;
    let restored = 0;
    tokens.forEach((t) => {
      const parts = out.split(t.token);
      if (parts.length > 1) restored += parts.length - 1;
      out = parts.join(t.value);
    });
    return { text: out, restored };
  }

  // Re-scan the payload with the same detectors: anything still found is a leak
  // the policy did not cover. This is the only honest way to claim "clean".
  function leakScan(redactedText) {
    return scan(redactedText);
  }

  /* --------------------------------------------------------------- audit */

  async function sha256Hex(str) {
    const buf = new TextEncoder().encode(str);
    const d = await crypto.subtle.digest('SHA-256', buf);
    return Array.from(new Uint8Array(d)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  // A hash chain, not a log: each entry commits to the previous one, so editing
  // history breaks every later hash. It proves what left this browser, which is
  // the question a compliance officer actually asks.
  async function appendEntry(ledger, entry) {
    const prev = ledger.length ? ledger[ledger.length - 1].hash : 'GENESIS';
    const body = {
      n: ledger.length + 1,
      at: entry.at,
      document: entry.document,
      payload: entry.payload,
      counts: entry.counts,
      tokens: entry.tokens,
      chars: entry.chars
    };
    const hash = await sha256Hex(prev + '|' + JSON.stringify(body));
    const record = Object.assign({}, body, { prev, hash });
    ledger.push(record);
    return record;
  }

  async function verifyLedger(ledger) {
    let prev = 'GENESIS';
    for (let i = 0; i < ledger.length; i++) {
      const e = ledger[i];
      const body = { n: e.n, at: e.at, document: e.document, payload: e.payload, counts: e.counts, tokens: e.tokens, chars: e.chars };
      const hash = await sha256Hex(prev + '|' + JSON.stringify(body));
      if (hash !== e.hash || e.prev !== prev) return { ok: false, brokenAt: i + 1 };
      prev = e.hash;
    }
    return { ok: true, brokenAt: null, entries: ledger.length };
  }

  /* ------------------------------------------------------------ scoring */

  // Precision/recall against hand-written gold spans. Gold is matched by text
  // (normalised), so a detector that grabs a wider span still counts as a hit;
  // a detector that grabs the wrong thing does not.
  function scoreCorpus(corpus) {
    const perType = {};
    const bump = (t, k) => { perType[t] = perType[t] || { tp: 0, fp: 0, fn: 0 }; perType[t][k]++; };
    let tpFindings = 0, fpFindings = 0, matchedGold = 0, totalGold = 0;
    const rows = [];

    corpus.forEach((doc) => {
      const findings = scan(doc.text);
      const gold = doc.gold.map(([type, text]) => [type, normalize(text).text]);
      const hit = gold.map(() => false);
      let docTp = 0, docFp = 0;

      findings.forEach((f) => {
        const v = normalize(f.value).text;
        // A finding is correct if it covers a gold entity of the same type.
        // Repeated occurrences of the same gold value still count as correct.
        const exact = gold.findIndex(([type, g], i) => !hit[i] && type === f.type && v.indexOf(g) >= 0);
        const anyOccurrence = gold.findIndex(([type, g]) => type === f.type && v.indexOf(g) >= 0);
        if (exact >= 0) { hit[exact] = true; docTp++; tpFindings++; bump(f.type, 'tp'); }
        else if (anyOccurrence >= 0) { docTp++; tpFindings++; bump(f.type, 'tp'); }
        else { docFp++; fpFindings++; bump(f.type, 'fp'); }
      });

      gold.forEach(([type], i) => {
        totalGold++;
        if (!hit[i]) { bump(type, 'fn'); } else { matchedGold++; }
      });

      rows.push({ id: doc.id, title: doc.title, gold: gold.length, found: findings.length, hit: docTp, fp: docFp });
    });

    const metrics = {};
    Object.keys(perType).forEach((t) => {
      const c = perType[t];
      const p = c.tp + c.fp ? c.tp / (c.tp + c.fp) : 0;
      const r = c.tp + c.fn ? c.tp / (c.tp + c.fn) : 0;
      metrics[t] = { tp: c.tp, fp: c.fp, fn: c.fn, p, r, f1: p + r ? (2 * p * r) / (p + r) : 0 };
    });

    const P = tpFindings + fpFindings ? tpFindings / (tpFindings + fpFindings) : 0;
    const R = totalGold ? matchedGold / totalGold : 0;
    return {
      precision: P, recall: R, f1: P + R ? (2 * P * R) / (P + R) : 0,
      tp: tpFindings, fp: fpFindings, fn: totalGold - matchedGold,
      gold: totalGold, perType: metrics, rows
    };
  }

  // Quasi-identifiers: each is harmless, the combination is not. Reported after
  // redaction, because that is when it matters.
  function quasiRisk(remaining) {
    const cats = {};
    remaining.forEach((f) => { cats[f.type] = true; });
    const present = ['DOB', 'ADDRESS_KR', 'ADDRESS_US', 'IP_PRIVATE'].filter((t) => cats[t]);
    return {
      present,
      level: present.length >= 2 ? 'high' : present.length === 1 ? 'medium' : 'low'
    };
  }

  global.AirlockCore = {
    TYPES, normalize, scan, redact, rehydrate, leakScan,
    luhn, rrnValid, brnValid, ibanValid,
    sha256Hex, appendEntry, verifyLedger, scoreCorpus, quasiRisk
  };
  if (typeof module !== 'undefined') module.exports = global.AirlockCore;
})(typeof window !== 'undefined' ? window : globalThis);
