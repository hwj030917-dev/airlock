# Airlock

**Your agent never sees the name. You still get it back.**

Airlock is a local-first airlock between your documents and an AI agent. Paste a support ticket, a
referral letter, a contract or a config file: it finds the personal data, swaps each value for a
consistent pseudonym, shows you exactly what would leave the browser — and when the agent answers
in tokens, it puts the real names back on your side.

The mapping never leaves the tab. There is no server, no API key, no model, and not a single
network request after the page loads.

Built for [GenHacks 2026](https://genhacks-open.devpost.com/) — *AI, Agentic Systems, Cybersecurity
and Dev Tools* track.

- **Live demo:** https://hwj030917-dev.github.io/airlock/
- **Demo video:** https://youtu.be/HXhcqO_UeE8

---

## The problem

People paste documents into agents — a customer's ticket, a patient's referral, a contract, a
`.env` file. The model is not the risk; the data path is. Once the text is in a context window it is
on someone else's disk, in someone else's logs, often in someone else's country.

The incumbent answer is "use our cloud DLP service", which asks you to hand the data to a fourth
party in order to keep it from a third. The other answer is doing it by hand, which fails the
moment the document is longer than a screen: you catch the resident number, and miss the account
number three lines down.

## What it does

| Step | What happens |
|---|---|
| **Document** | Detects 24 entity types across Korean and English text, with live highlighting and a one-line justification per span. Text is normalised first — full-width digits, zero-width characters and digits spaced out to dodge filters are all caught. |
| **Airlock** | Each distinct value becomes one consistent token (`[PERSON_KR_1]`). You choose the policy per type. The payload is re-scanned with the same detectors before it goes anywhere. |
| **Return path** | The agent answers in tokens; Airlock restores the real values locally. This is the half every other redaction tool leaves to you. |
| **Ledger** | Every send is a SHA-256 hash-chain entry: entry *n* commits to entry *n-1*, so an edited history breaks every later hash. A tamper test demonstrates it. |
| **Scorecard** | The tool publishes its own precision, recall and F1 against hand-annotated gold spans, per type, plus a leak test that re-scans every redacted payload. |

### Detection

Structured identifiers are checked with their real algorithms, not just their shape:

- **Korean resident numbers** — the 13-digit checksum, so an invented number is not flagged as one
- **Korean business numbers** — the 10-digit checksum
- **Payment cards** — Luhn, across Visa/Mastercard/Amex/UnionPay lengths
- **IBANs** — mod-97
- **AWS keys, Slack tokens, JWTs, private key blocks, plaintext passwords** (including the password
  inside a `postgres://user:pass@host` URL), internal IPs
- **Contact and identity** — Korean and US phone numbers, email, Korean road addresses, US street
  addresses, names anchored to a role word or honorific, dates of birth, student and medical record
  numbers
- **High-entropy strings** that match no known format (≥32 chars, mixed case, digits, ≥3.6 bits per
  character) as a backstop for the secret you forgot to name

## Evaluation

The Scorecard tab scores the detector against 9 hand-written documents and 39 gold entities,
including one clean control document with no personal data at all.

| | value |
|---|---|
| Precision | 0.95 |
| Recall | 0.92 |
| F1 | 0.94 |
| Documents with a residual leak after redaction | 0 |
| Findings on the clean control document | 0 |

The two false positives are worth naming, because they are the interesting part: the placeholder
fields `담당자: 미정` and `환자: 없음` are read as Korean names. The three misses are the structural
limit of a rule engine: a bare name with no role word (`철수에게`), an account at a bank that is not
in the list (`새마을금고`), and a city-level address with no province prefix (`전주시`).

Every number is deterministic — detection involves no sampling and no model — so the Scorecard can
be re-run and will produce exactly these values.

## What this is not

- **Not a guarantee.** Regex plus checksums is a strong net for structured identifiers and a weak
  net for names. The payload re-scan tells you what *this* detector suite can see, not what a
  determined human could infer from what remains.
- **Not a model.** No LLM is in the detection path. Deliberate: a detector that needs an API key
  cannot be the thing that keeps your data off an API.
- **Not a compliance certificate.** It produces evidence — a hash-chained record of what left and
  which categories it was — not a legal opinion.
- **Not complete.** Korean and English formats only. Scanned PDFs, images and handwriting are out
  of scope: there is no OCR here.

## Running it

```
git clone https://github.com/hwj030917-dev/airlock
cd airlock
python3 -m http.server 8000        # or open index.html
```

No build step, no dependencies. `index.html` + `style.css` + three scripts:

```
src/data.js      the sample documents and the labelled corpus
src/core.js      normalisation, detectors, validators, redaction, re-identification, hash chain
src/app.js       interface
tools/check.py   headless smoke test: airlock a document, send it, restore it, verify the chain,
                 run the tamper test, open the scorecard, cycle every sample
```

`core.js` has no DOM dependency and exports the same functions to `window` and to Node, so the
detector can be tested or reused outside the page.

## Data and credit

Every document in this repository is synthetic and written for the prototype. The resident,
business and card numbers carry valid check digits and belong to nobody — they are there so the
validators can be seen accepting real-shaped input. No analytics, no cookies, no network requests
after load. AI assistance (Claude) was used for drafting and code review, disclosed under the
GenHacks rules; the detector design, the evaluation and every product decision are the author's.

MIT licensed.
