# Devpost submission — Airlock (GenHacks 2026)

**Project title:** Airlock — your agent never sees the name

**Tagline (≤ 200 chars):**
A local-first airlock between your documents and an AI agent: it swaps personal data for consistent pseudonyms, proves what left, and restores the real names on your side of the gate.

**Track:** AI, Agentic Systems, Cybersecurity, and Dev Tools

**Links**
- Live demo: https://hwj030917-dev.github.io/airlock/
- Source: https://github.com/hwj030917-dev/airlock
- Demo video: https://youtu.be/HXhcqO_UeE8
- Screenshots: docs/01-detect.png … docs/05-scorecard.png

---

## Inspiration

Everyone I know has pasted something they should not have into a chatbot: a customer's support ticket with a resident registration number in it, a referral letter, a `.env` file with an AWS key. The model is not the risk — the data path is. Once the text is in a context window it is on someone else's disk, in someone else's logs, often in someone else's country.

The incumbent answer is "use our cloud DLP service", which asks you to hand the document to a fourth party in order to keep it from a third. The other answer is doing it by hand, and that fails the moment the document is longer than one screen: you catch the resident number, and miss the account number three lines down.

I built Airlock on a narrow bet: for a document you are about to paste, the scrubbing should happen where the document already is — in the browser, with no server in the loop at all.

## What it does

**Detect.** 24 entity types across Korean and English: resident numbers, foreign resident numbers, US SSNs, payment cards, bank accounts, IBANs, business numbers, phones, emails, addresses, role-anchored names, dates of birth, student and medical record numbers, AWS keys, Slack tokens, JWTs, private key blocks, plaintext passwords (including the one inside a `postgres://user:pass@host` URL), internal IPs — plus a high-entropy catch-all for the secret you forgot to name.

**Verify, don't guess.** Structured identifiers are checked with their real algorithms: the 13-digit Korean resident-number checksum, the 10-digit business-number checksum, Luhn for cards, mod-97 for IBANs. A number that merely *looks* like a resident number is not flagged as one.

**Normalise before matching.** Full-width digits, zero-width characters and spaces inserted between digits are the three cheapest ways to slip a number past a filter. The text is normalised first while an index map keeps every match pointing at the original characters, so the redaction still removes exactly the right span — the spaced-out `9 0 0 1 0 1 - 1 2 3 4 5 6 8` in the demo is caught, and so is an email with a zero-width space inside it.

**Pseudonymise consistently.** Each distinct value becomes one token (`[PERSON_KR_1]`) that repeats wherever the value repeated. Consistency is the point: the agent can say "the refund goes to [ACCOUNT_KR_1] and the confirmation to [EMAIL_1]" and still be understood, which a blur cannot do.

**Prove what left.** The payload is re-scanned with the same detectors before it goes anywhere (the demo shows 0 remaining hits), and each send is written into a SHA-256 hash chain: entry *n* commits to entry *n-1*, so editing history breaks every later hash. The ledger stores hashes, categories and counts — never the values. A tamper test edits a copy on screen and shows verification failing, which is the only way to trust that it is doing anything.

**Get the answer back.** The agent replies in tokens; Airlock restores the real values locally. This is the half of the job most redaction tools skip, and the half that makes the tool usable — you can actually send the answer on to a colleague.

## How I built it

Three scripts and no dependencies: `src/core.js` (normalisation, detectors, validators, redaction, re-identification, hash chain), `src/app.js` (interface), `src/data.js` (synthetic documents and a labelled corpus). Vanilla JavaScript, Web Crypto for SHA-256, no framework, no build step, no network request after the page loads. `core.js` has no DOM dependency and exports to both `window` and Node, so the detector can be tested or reused outside the page.

**Overlap resolution.** Matches are resolved longest-first, then by severity, so an address is not shredded into numbers and a card is not swallowed by a phone rule.

**The detector suite.** 20 rules plus four validators plus an entropy backstop. Names are only flagged when a role word or honorific introduces them — a deliberate precision-for-recall trade that the scorecard makes visible.

**The hard part.** Making the tool honest about itself. A security tool that says "safe" is worse than useless if it is guessing. So the payload re-scan is part of the product, not the test suite, and the scorecard below ships in the app.

## Evaluation

The Scorecard tab scores the detector against 9 documents I wrote and annotated, 39 gold entities, including one clean control document with no personal data at all — a document that exists only so false positives have somewhere to be visible.

| | value |
|---|---|
| Precision | 0.95 |
| Recall | 0.92 |
| F1 | 0.94 |
| Documents with a residual leak after redaction | 0 |
| Findings on the clean control | 0 |

The two false positives are the interesting part: the placeholder fields `담당자: 미정` and `환자: 없음` are read as Korean names. The three misses are the structural limit of a rule engine — a bare name with no role word (`철수에게`), an account at a bank that is not in the list (`새마을금고`), and a city-level address with no province prefix (`전주시`). All five are shown in the app's per-document table, not buried.

Detection is deterministic — no sampling, no model — so every number reproduces exactly.

## Challenges

**Making a regex survive obfuscation.** My first version worked on the raw string and missed everything that had been spaced out or hidden behind a zero-width character. Normalising with an index map back to the original was the fix, and it is the single most useful piece of code in the project: detection sees clean text, redaction edits the real one.

**Overlapping rules.** A card number inside an account number inside an address. Longest-first then severity turned a mess of overlapping spans into a stable list.

**Proving the proof is real.** A hash chain that nobody can test is decoration. Building the tamper test — edit a copy, verify, watch it break — forced the chain to be genuinely chained rather than a hash of each row.

**Resisting the temptation to hide the failures.** The first scorecard run showed 100% precision because I had only written documents my rules handled. Adding documents designed to break it (bare names, an unlisted bank, placeholders) dropped the numbers and made the tool better.

## What I learned

Redaction is not the hard part; consistency and reversibility are. A blur is safe and useless, because the agent cannot reason about what it cannot name. And in security tooling, publishing your own error rate is not a weakness — it is the only way a user can decide whether to trust the payload scan.

## What's next

- Port the detector to a browser extension and a CLI so the same rules cover a paste into a web app and a file sent from a terminal.
- Add Korean PDF/OCR extraction so scanned referral letters are covered (out of scope today, and stated as such).
- Replace the static token map with a per-session key and encrypted export, so a mapping can survive a page reload without ever sitting in plain text.
- Grow the corpus into a public benchmark with documents from other domains, and report the numbers that come out.

## Honest limits

- **Not a guarantee.** Regex plus checksums is a strong net for structured identifiers and a weak net for names. The payload re-scan tells you what *this* suite can see, not what a determined human could infer from what remains.
- **No model in the loop.** Deliberate: a detector that needs an API key cannot be the thing that keeps your data off an API.
- **Not a compliance certificate.** It produces evidence — a hash-chained record of what left and which categories it was — not a legal opinion.
- **Korean and English formats only.** Scanned PDFs, images and handwriting are out of scope; there is no OCR here.

## Built with

`javascript` · `html` · `css` · `web-crypto` · SHA-256 hash chain — no libraries, no framework, no backend, no network.

---

## 한국어 요약 (원준님 확인용)

**한 줄:** AI 에이전트에 문서를 붙여넣기 전, 브라우저 안에서만 개인정보를 일관된 토큰으로 바꾸고, 무엇이 나갔는지 해시체인으로 증명하며, 답변의 토큰을 다시 실제 값으로 되돌리는 "에어락".

**핵심 화면 5개**
1. **탐지** — 6개 식별자(이름·전화·주민번호·주소·카드·계좌)를 하이라이트하고 각각 한 줄 근거 표시. 체크섬 검증 통과 표시
2. **에어락** — 유형별 정책 체크박스, `[RRN_1]` 같은 일관 토큰 페이로드, 전송 전 재검사("남은 탐지 0건")
3. **복원** — 에이전트 답변의 토큰을 실제 값으로 로컬 복원
4. **원장** — SHA-256 해시체인, 검증 성공/변조 테스트 실패 화면
5. **성적표** — 정밀도 0.95 / 재현율 0.92 / F1 0.94, 유출 0건, 오탐 2·미탐 3건까지 공개

**추천 저장소 이름:** `airlock` (사용 중)
