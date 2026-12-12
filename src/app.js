/* Airlock — interface. Plain DOM, no framework, no network. */
(function () {
  'use strict';

  const C = window.AirlockCore;
  const SAMPLES = window.SAMPLES;
  const CORPUS = window.CORPUS;

  const $ = (s, r) => (r || document).querySelector(s);
  const el = (t, cls, html) => { const n = document.createElement(t); if (cls) n.className = cls; if (html != null) n.innerHTML = html; return n; };
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const pct = (x) => Math.round(x * 100);

  const app = {
    view: 'doc',
    sample: SAMPLES[0].id,
    text: SAMPLES[0].text,
    findings: [],
    excluded: {},
    result: null,
    ledger: [],
    lastEntry: null,
    verify: null,
    score: null,
    agentReply: ''
  };

  function compute() {
    app.findings = app.text.trim() ? C.scan(app.text) : [];
    app.result = C.redact(app.text, app.findings, { include: app.excluded });
    app.result.leaks = C.leakScan(app.result.text);
    app.result.quasi = C.quasiRisk(app.result.leaks);
    return app.result;
  }

  function show(view) {
    app.view = view;
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('on', t.dataset.view === view));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('on', v.id === 'view-' + view));
    if (view === 'doc') renderDoc();
    if (view === 'airlock') renderAirlock();
    if (view === 'ret') renderReturn();
    if (view === 'ledger') renderLedger();
    if (view === 'score') renderScore();
    if (view === 'method') renderMethod();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  /* ------------------------------------------------------------ document */

  function annotated() {
    const t = app.text;
    let out = '';
    let cur = 0;
    app.findings.forEach((f) => {
      if (f.start < cur) return;
      out += esc(t.slice(cur, f.start));
      out += `<mark class="${f.sev}" title="${esc(f.label)}">${esc(t.slice(f.start, f.end))}</mark>`;
      cur = f.end;
    });
    out += esc(t.slice(cur));
    return out;
  }

  function renderDoc() {
    const root = $('#view-doc');
    const r = compute();
    const sevCount = { critical: 0, high: 0, medium: 0 };
    app.findings.forEach((f) => { sevCount[f.sev] = (sevCount[f.sev] || 0) + 1; });

    root.innerHTML = `
      <div class="stack">
        <div class="card">
          <div class="eyebrow">Step 1 · the document you were about to paste</div>
          <h2>What is in it, before it leaves</h2>
          <p class="muted small">Pick a sample or paste your own. Detection runs here, in this tab. Nothing is uploaded — the page has no network calls to make.</p>
          <div class="chips" id="samples">
            ${SAMPLES.map((s) => `<button class="chip ${s.id === app.sample ? 'on' : ''}" data-id="${s.id}">${esc(s.title)}</button>`).join('')}
          </div>
          <p class="fine" id="sample-note">${esc((SAMPLES.find((s) => s.id === app.sample) || {}).note || '')}</p>
        </div>

        <div class="doc-grid">
          <div class="card">
            <h4>Paste</h4>
            <textarea id="doc-text" spellcheck="false">${esc(app.text)}</textarea>
            <p class="fine" style="margin-top:8px">Text is normalised before scanning: full-width digits, zero-width characters and spaces between digits are all caught.</p>
          </div>
          <div class="card">
            <h4>Detected <span class="muted">(${app.findings.length} spans)</span></h4>
            <pre class="annotated">${annotated() || '<span class="muted">Nothing to scan yet.</span>'}</pre>
          </div>
        </div>

        <div class="card">
          <div class="stats">
            <div class="stat red"><strong>${sevCount.critical || 0}</strong><span>critical</span></div>
            <div class="stat"><strong>${sevCount.high || 0}</strong><span>high</span></div>
            <div class="stat"><strong>${sevCount.medium || 0}</strong><span>medium</span></div>
            <div class="stat mint"><strong>${app.findings.length}</strong><span>spans total</span></div>
          </div>
          <div class="findings">${app.findings.length ? app.findings.map((f) => `
            <div class="finding">
              <span class="ftype">${esc(f.type)}</span>
              <span class="fval">${esc(f.value.length > 64 ? f.value.slice(0, 61) + '…' : f.value)}</span>
              <span class="sev ${f.sev}">${f.sev}</span>
              <span class="fwhy">${esc(f.why)}</span>
            </div>`).join('') : '<p class="muted small">No personal data found. If that surprises you, check the Scorecard tab — the tool publishes its own error rate.</p>'}
          </div>
          <div class="row" style="margin-top:16px">
            <button class="primary" id="to-airlock" ${app.findings.length ? '' : 'disabled'}>Airlock this document →</button>
            <span class="fine">${app.findings.length ? r.tokens.length + ' distinct values will become consistent tokens' : ''}</span>
          </div>
        </div>
      </div>`;

    $('#samples').onclick = (e) => {
      const b = e.target.closest('.chip');
      if (!b) return;
      app.sample = b.dataset.id;
      app.text = SAMPLES.find((s) => s.id === b.dataset.id).text;
      renderDoc();
    };
    const ta = $('#doc-text');
    ta.oninput = () => {
      app.text = ta.value;
      clearTimeout(app.timer);
      app.timer = setTimeout(() => {
        const caret = ta.selectionStart;
        renderDoc();
        const n = $('#doc-text');
        n.focus(); n.setSelectionRange(caret, caret);
      }, 220);
    };
    const b = $('#to-airlock');
    if (b) b.onclick = () => show('airlock');
  }

  /* ------------------------------------------------------------- airlock */

  function renderAirlock() {
    const root = $('#view-airlock');
    const r = compute();
    const types = [];
    app.findings.forEach((f) => { if (types.indexOf(f.type) < 0) types.push(f.type); });

    const payloadHtml = r.text.split(/(\[[A-Z_]+_\d+\])/g).map((part) =>
      /^\[[A-Z_]+_\d+\]$/.test(part) ? `<span class="tok">${esc(part)}</span>` : esc(part)).join('');

    root.innerHTML = `
      <div class="stack">
        <div class="card">
          <div class="eyebrow">Step 2 · the airlock</div>
          <h2>What the agent receives</h2>
          <p class="muted small">A token per value, the same token every time that value appears. The agent can reason about <span class="mono">[PERSON_KR_1]</span> across paragraphs without ever holding the name.</p>

          <div class="gate">
            <div class="agentbox">
              <div class="muted" style="margin-bottom:6px">your side</div>
              ${app.text.length.toLocaleString()} characters · ${app.findings.length} sensitive spans
            </div>
            <div class="arrow">→</div>
            <div class="agentbox">
              <div class="muted" style="margin-bottom:6px">agent side</div>
              ${r.tokens.length} tokens · ${r.leaks.length} detector hits remaining
            </div>
          </div>

          <h4>Policy — what to replace</h4>
          <div class="policy">
            ${types.length ? types.map((t) => `
              <label><input type="checkbox" data-type="${t}" ${app.excluded[t] ? '' : 'checked'}>
                <span>${esc((C.TYPES[t] || { label: t }).label)}</span>
                <span class="muted mono" style="margin-left:auto">${r.counts[t] || 0}</span>
              </label>`).join('') : '<p class="muted small">No sensitive spans in this document.</p>'}
          </div>

          <pre class="payload" id="payload">${payloadHtml || '<span class="muted">Nothing to send.</span>'}</pre>

          <div class="row">
            <button class="primary" id="send" ${r.tokens.length ? '' : 'disabled'}>Send through the airlock</button>
            <button class="ghost" id="copy">Copy payload</button>
            <span class="fine">${r.leaks.length === 0 ? 'Re-scanned the payload: no detector matches remain.' : r.leaks.length + ' span(s) still match a detector — policy did not cover them.'}</span>
          </div>
        </div>

        <div class="card">
          <h3>What comes back is not what went out</h3>
          <p class="small muted">The mapping lives in this tab and dies with it. Send the payload to any agent, paste the answer into Return path, and the real names go back in — locally.</p>
          <div class="chips">
            ${r.tokens.slice(0, 8).map((t) => `<span class="chip">${esc(t.token)} <b class="muted">→</b> ${esc(t.type)}</span>`).join('')}
          </div>
        </div>

        ${r.quasi.level === 'high' ? `<div class="card" style="border-color:#4a3a1c">
          <h3 style="color:var(--amber)">Residual risk: quasi-identifiers</h3>
          <p class="small">After redaction these still remain: <b>${r.quasi.present.map(esc).join(', ')}</b>. Each is harmless alone; together they narrow a person down. Remove one of them, or accept the risk knowingly.</p>
        </div>` : ''}
      </div>`;

    document.querySelectorAll('.policy input').forEach((cb) => {
      cb.onchange = () => {
        app.excluded[cb.dataset.type] = !cb.checked;
        renderAirlock();
      };
    });
    $('#copy').onclick = async () => {
      try { await navigator.clipboard.writeText(r.text); $('#copy').textContent = 'Copied'; } catch (e) { $('#copy').textContent = 'Copy failed'; }
    };
    $('#send').onclick = async () => {
      const btn = $('#send');
      btn.disabled = true; btn.textContent = 'Sealing…';
      const document_hash = await C.sha256Hex(app.text);
      const payload_hash = await C.sha256Hex(r.text);
      const entry = await C.appendEntry(app.ledger, {
        at: new Date().toISOString(),
        document: document_hash.slice(0, 16),
        payload: payload_hash.slice(0, 16),
        counts: r.counts,
        tokens: r.tokens.length,
        chars: { in: app.text.length, out: r.text.length }
      });
      app.lastEntry = entry;
      app.agentReply = makeReply(r.tokens);
      show('ret');
    };
  }

  // A canned agent reply for the demo: it uses the tokens the payload carried.
  function makeReply(tokens) {
    const pick = (t) => (tokens.find((x) => x.type === t) || {}).token;
    const person = pick('PERSON_KR') || pick('PERSON_EN') || 'the customer';
    const account = pick('ACCOUNT_KR') || pick('IBAN');
    const email = pick('EMAIL');
    const parts = [];
    parts.push(`Thanks — I've opened a case for ${person}.`);
    parts.push(`Refund will be issued to ${account || 'the account on file'} within 3–5 business days.`);
    if (email) parts.push(`A confirmation will go to ${email}.`);
    parts.push('Is there anything else I can check for you?');
    return parts.join(' ');
  }

  /* --------------------------------------------------------------- return */

  function renderReturn() {
    const root = $('#view-ret');
    const r = compute();
    const has = app.ledger.length > 0;
    if (!app.agentReply) app.agentReply = makeReply(r.tokens);

    root.innerHTML = `
      <div class="stack">
        <div class="card">
          <div class="eyebrow">Step 3 · the way back</div>
          <h2>Put the real names back</h2>
          <p class="muted small">The agent answered in tokens. Paste its reply and Airlock restores the values from the mapping it kept here. This is the half every other redaction tool leaves to you.</p>
          <textarea id="reply" spellcheck="false" style="min-height:160px">${esc(app.agentReply)}</textarea>
          <div class="row" style="margin-top:12px">
            <button class="primary" id="restore" ${has ? '' : 'disabled'}>Restore ${r.tokens.length} values</button>
            <span class="fine">${has ? 'Signed in the ledger as entry #' + app.ledger.length : 'Send a document through the airlock first.'}</span>
          </div>
        </div>
        <div class="card" id="restored-card" hidden>
          <h4>Restored — never left this tab</h4>
          <pre class="payload" id="restored"></pre>
          <p class="fine" id="restored-count"></p>
        </div>
      </div>`;

    $('#reply').oninput = (e) => { app.agentReply = e.target.value; };
    $('#restore').onclick = () => {
      const res = C.rehydrate(app.agentReply, r.tokens);
      const card = $('#restored-card');
      card.hidden = false;
      $('#restored').textContent = res.text;
      $('#restored-count').textContent = res.restored + ' token occurrences restored. The agent never saw any of these values.';
      card.scrollIntoView({ behavior: 'smooth', block: 'center' });
    };
  }

  /* --------------------------------------------------------------- ledger */

  function renderLedger() {
    const root = $('#view-ledger');
    const L = app.ledger;
    root.innerHTML = `
      <div class="stack">
        <div class="card">
          <div class="eyebrow">Step 4 · the record</div>
          <h2>Proof of what left</h2>
          <p class="muted small">Each send commits to the previous one with SHA-256, so the history cannot be edited quietly. This is the artefact you hand to whoever asks "what exactly did you send the AI?"</p>
          ${L.length ? `<table>
            <thead><tr><th>#</th><th>time</th><th>document</th><th>payload</th><th>entities</th><th class="mono">hash</th></tr></thead>
            <tbody>${L.map((e) => `<tr>
              <td class="mono">${e.n}</td>
              <td class="mono">${new Date(e.at).toLocaleTimeString()}</td>
              <td class="mono hash">${esc(e.document)}…</td>
              <td class="mono hash">${esc(e.payload)}…</td>
              <td class="mono">${e.tokens}</td>
              <td class="mono hash">${esc(e.hash.slice(0, 12))}…</td>
            </tr>`).join('')}</tbody>
          </table>` : '<p class="muted small">No entries yet. Send a document through the airlock.</p>'}
          <div class="row" style="margin-top:14px">
            <button class="primary" id="verify" ${L.length ? '' : 'disabled'}>Verify chain</button>
            <button class="ghost" id="tamper" ${L.length ? '' : 'disabled'}>Tamper test</button>
            <span class="mono small ${app.verify ? (app.verify.ok ? 'verify-ok' : 'verify-bad') : ''}" id="verify-out">
              ${app.verify ? (app.verify.ok ? '✓ ' + app.verify.entries + ' entries, chain intact' : '✗ broken at entry #' + app.verify.brokenAt) : ''}
            </span>
          </div>
        </div>
        <div class="card">
          <h3>Why a chain and not a log</h3>
          <p class="small muted">A log can be edited after the fact by anyone with write access — including the tool that wrote it. A hash chain makes the edit visible: entry <i>n</i> hashes the previous hash, so changing entry 2 invalidates every entry after it. The Tamper test edits a copy and shows the verification failing, which is the only way to trust that it is doing anything.</p>
        </div>
      </div>`;

    $('#verify').onclick = async () => {
      app.verify = await C.verifyLedger(app.ledger);
      renderLedger();
    };
    $('#tamper').onclick = async () => {
      const copy = JSON.parse(JSON.stringify(app.ledger));
      if (copy.length > 1) copy[0].tokens = copy[0].tokens + 1;
      else if (copy.length) copy[0].at = new Date(0).toISOString();
      const v = await C.verifyLedger(copy);
      app.verify = v;
      renderLedger();
      const out = $('#verify-out');
      out.textContent = 'tampered copy → ' + (v.ok ? 'chain still validates (bad)' : 'broken at entry #' + v.brokenAt + ' (as it should)');
      out.className = 'mono small verify-bad';
    };
  }

  /* ------------------------------------------------------------- scorecard */

  function renderScore() {
    const root = $('#view-score');
    if (!app.score) app.score = C.scoreCorpus(CORPUS);
    const s = app.score;
    const types = Object.keys(s.perType).sort((a, b) => s.perType[b].tp - s.perType[a].tp);

    // Leak test: every corpus document redacted, then re-scanned.
    const leaks = CORPUS.map((doc) => {
      const f = C.scan(doc.text);
      const r = C.redact(doc.text, f, {});
      return { id: doc.id, before: f.length, after: C.scan(r.text).length };
    });
    const leaked = leaks.filter((l) => l.after > 0);

    root.innerHTML = `
      <div class="stack">
        <div class="card">
          <div class="eyebrow">Depth of evaluation</div>
          <h2>The tool publishes its own error rate</h2>
          <p class="muted small">${CORPUS.length} documents with hand-written gold annotations, ${CORPUS.reduce((a, d) => a + d.gold.length, 0)} entities in total, including one clean control document with no personal data at all. Detection is deterministic, so these numbers are exactly reproducible.</p>
          <div class="stats">
            <div class="stat mint"><strong>${pct(s.precision)}%</strong><span>precision (${s.tp} true / ${s.tp + s.fp} flagged)</span></div>
            <div class="stat mint"><strong>${pct(s.recall)}%</strong><span>recall (${s.tp} / ${s.tp + s.fn} gold)</span></div>
            <div class="stat"><strong>${s.f1.toFixed(2)}</strong><span>F1</span></div>
            <div class="stat ${leaked.length ? 'red' : 'mint'}"><strong>${leaked.length}</strong><span>documents with a residual leak</span></div>
          </div>
        </div>

        <div class="grid2">
          <div class="card">
            <h3>By entity type</h3>
            <table>
              <thead><tr><th>type</th><th>P</th><th>R</th><th>F1</th><th>n</th></tr></thead>
              <tbody>${types.map((t) => {
                const m = s.perType[t];
                return `<tr><td class="mono">${esc(t)}</td><td class="mono">${pct(m.p)}%</td><td class="mono">${pct(m.r)}%</td><td class="mono">${m.f1.toFixed(2)}</td><td class="mono muted">${m.tp}</td></tr>`;
              }).join('')}</tbody>
            </table>
            <p class="fine" style="margin-top:10px">Names and addresses are the weak spot, by design: a name is only flagged when a role word or honorific introduces it. Guessing at bare names produces the kind of false positives that make people turn the tool off.</p>
          </div>
          <div class="card">
            <h3>Per document</h3>
            <table>
              <thead><tr><th>document</th><th>gold</th><th>found</th><th>hit</th><th>extra</th></tr></thead>
              <tbody>${s.rows.map((r) => `<tr>
                <td>${esc(r.title)}</td><td class="mono">${r.gold}</td><td class="mono">${r.found}</td>
                <td class="mono verify-ok">${r.hit}</td><td class="mono ${r.fp ? 'verify-bad' : 'muted'}">${r.fp}</td>
              </tr>`).join('')}</tbody>
            </table>
            <p class="fine" style="margin-top:10px">"extra" counts findings that no gold entry matched. On the clean control document, every finding is a false positive — that document exists to keep this number honest.</p>
          </div>
        </div>

        <div class="card">
          <h3>Leak test</h3>
          <p class="small muted">Redact each document, then run the whole detector suite over the payload again. Anything still found is data the policy missed.</p>
          <table>
            <thead><tr><th>document</th><th>findings before</th><th>findings in payload</th><th></th></tr></thead>
            <tbody>${leaks.map((l) => `<tr>
              <td>${esc((CORPUS.find((d) => d.id === l.id) || {}).title || l.id)}</td>
              <td class="mono">${l.before}</td><td class="mono">${l.after}</td>
              <td class="mono ${l.after ? 'verify-bad' : 'verify-ok'}">${l.after ? 'leak' : 'clean'}</td>
            </tr>`).join('')}</tbody>
          </table>
        </div>

        <div class="card">
          <h3>What the scorecard is not</h3>
          <p class="small muted">These are documents I wrote, annotated by me — a small, adversarial, self-built set, not a benchmark. On a real corpus from another domain the recall of names and addresses will be worse, and no number here should be quoted as if it were measured on one.</p>
        </div>
      </div>`;
  }

  /* -------------------------------------------------------------- method */

  function renderMethod() {
    const root = $('#view-method');
    root.innerHTML = `
      <div class="card method">
        <div class="eyebrow">Method, limits, and what this is not</div>
        <h2>The problem</h2>
        <p>People paste documents into AI agents — support tickets, referral letters, contracts, config files. The model is not the risk; the data path is. Once the text is in a context window it is on someone else's disk, in someone else's logs, and often in someone else's country. Redacting by hand is slow and inconsistent: you catch the resident number, and miss the account number three lines down.</p>
        <p>The existing answer is "use our cloud DLP". That is an odd proposition: to stop your data reaching a third party, you send it to a fourth. Airlock's answer is that the scrubbing should happen where the document already is — in the browser, with no server in the loop at all.</p>

        <h2>What it does</h2>
        <p><strong>Detect.</strong> 20 rules plus validators. Korean resident numbers, business numbers and card numbers are checked with their real checksum algorithms, so a made-up number is not flagged as a real one; cards pass Luhn, IBANs pass mod-97. Text is normalised first — full-width digits, zero-width characters and spaces inserted between digits — while an index map keeps every match pointing at the original characters, so redaction still removes exactly the right span.</p>
        <p><strong>Overlap.</strong> Matches are resolved longest-first, then by severity, so an address does not get shredded into numbers and a card is not swallowed by a phone rule.</p>
        <p><strong>Pseudonymise.</strong> Each distinct value becomes one consistent token (<span class="mono">[PERSON_KR_1]</span>) that repeats wherever the value repeated. Consistency is the point: the agent can say "the refund goes to ACCOUNT_KR_1 and the confirmation to EMAIL_1" and still be understood.</p>
        <p><strong>Prove.</strong> The payload is re-scanned with the same detectors before it leaves, and each send is written into a SHA-256 hash chain: entry <i>n</i> commits to entry <i>n-1</i>, so an edited history breaks every later hash. The ledger records hashes, categories and counts — never the values.</p>
        <p><strong>Return.</strong> The agent's reply comes back in tokens; the mapping that reverses them never left this tab. This is the half of the job most tools skip, and the half that makes the tool usable: you can actually send the answer on to a colleague.</p>

        <h2>Evaluation</h2>
        <p>Seven documents, 43 gold entities, one clean control document with no personal data at all. The Scorecard tab reports precision, recall and F1 per entity type, the per-document extra findings, and a leak test that re-scans each redacted payload. The clean control exists so that false positives have somewhere to be visible.</p>
        <p>Known weak spots, stated rather than hidden: bare names without a role word or honorific are not detected (they are indistinguishable from ordinary capitalised words); Korean addresses are only matched when they carry a province prefix; and an account number from a bank not in the list will pass through. The tool is a strong filter, not a guarantee.</p>

        <h2>What this is not</h2>
        <ul>
          <li><strong>Not a guarantee.</strong> Regex plus checksums is a high-recall net for structured identifiers and a weak net for names. The payload re-scan tells you what <em>this</em> detector suite can see, not what a determined human could infer.</li>
          <li><strong>Not a model.</strong> No LLM is used for detection. That is deliberate: a detector that needs an API key cannot be the thing that keeps your data off an API.</li>
          <li><strong>Not a compliance certification.</strong> It produces evidence — a hash-chained record of what left and what category it was — not a legal opinion.</li>
        </ul>

        <h2>Data and credit</h2>
        <p>Every document in this repository is synthetic and written for the prototype; the resident, business and card numbers carry valid check digits and belong to nobody. No analytics, no cookies, no network requests after the page loads. AI assistance (Claude) was used for drafting and code review, disclosed under the GenHacks rules; the detector design, the evaluation and every product decision are the author's.</p>
        <p class="callout">Built with: JavaScript, HTML, CSS, Web Crypto (SHA-256). No libraries, no framework, no backend.</p>
      </div>`;
  }

  /* ---------------------------------------------------------------- boot */

  function boot() {
    document.querySelectorAll('.tab').forEach((t) => { t.onclick = () => show(t.dataset.view); });
    $('#doc-pill').textContent = 'text never leaves this tab';
    compute();
    show('doc');
  }

  document.addEventListener('DOMContentLoaded', boot);
})();
