/* Airlock — documents and a small labelled corpus.
 *
 * All personal data below is synthetic. Korean resident numbers, business
 * numbers and card numbers carry valid check digits so the validators can be
 * seen accepting real-shaped input (and rejecting invented digits).
 */

const SAMPLES = [
  {
    id: 'ticket',
    lang: 'ko',
    title: 'Support ticket',
    note: 'A customer-service paste: the kind of text people drop into a chatbot every day.',
    text: `[상담 접수] 접수번호 CS-20261209-0142

고객명: 김서연
연락처: 010-2847-6613
주민등록번호: 900101-1234568
주소: 서울특별시 마포구 월드컵북로 396, 302동 1204호
결제수단: 신한카드 4532-0151-1283-0366
환불 계좌: 국민은행 123456-01-789012

문의 내용: 지난주에 주문한 코트의 사이즈가 맞지 않아 교환을 요청드립니다.
교환 접수는 했는데 아직 회수 기사님 연락이 없어서요. 환불로 진행할 경우
위 계좌로 입금 부탁드립니다. 감사합니다.`
  },
  {
    id: 'referral',
    lang: 'ko',
    title: 'Clinic referral',
    note: 'A medical referral letter. Health data plus identifiers is the worst case to paste anywhere.',
    text: `의뢰서 · 한결가정의원

환자 성명: 박지훈
등록번호: 970101-5123451
생년월일: 1997-01-01
연락처: 010-3319-7742
보호자: 박영수 (010-8821-0043)
진단명: 상세불명의 위염 (K29.7)
주소: 부산광역시 해운대구 센텀로 88

상기 환자는 3주간 상복부 통증이 지속되어 상급기관 내시경 검사를 의뢰합니다.
복용 중인 약물은 없습니다.`
  },
  {
    id: 'student',
    lang: 'en',
    title: 'Student record',
    note: 'An advising note with an SSN-shaped field — the American version of the same mistake.',
    text: `Student record · Spring 2026

Name: Emily R. Carter
Date of birth: 2004-03-17
Student ID: 2021-8843-002
Email: e.carter@northfield.edu
Phone: +1 (415) 555-0142
Address: 1420 Sutter Street, Apt 6B, San Francisco, CA 94109
Advisor: Dr. Marcus Webb
SSN: 123-45-6789

Emily is on academic probation after a difficult transfer term and has asked
for a reduced course load next semester. She is meeting the writing centre weekly.`
  },
  {
    id: 'contract',
    lang: 'ko',
    title: 'Contract draft',
    note: 'Business identifiers and a settlement account — the kind of paste that ends up in a vendor chatbot.',
    text: `용역계약서 (초안)

계약 상대방: 주식회사 한빛물산
사업자등록번호: 123-45-67891
대표자: 이재현
연락처: 02-3471-8890
입금 계좌: 우리은행 1002-345-678901
담당자 이메일: jaehyun.lee@hanbit.co.kr

계약 기간은 2027년 1월 1일부터 12월 31일까지로 하며, 대금은 매월 말일에
지급한다. 비밀유지 조항은 계약 종료 후 3년간 존속한다.`
  },
  {
    id: 'code',
    lang: 'en',
    title: 'Deploy notes',
    note: 'A commit-adjacent paste: credentials a developer drops into an agent to "debug the config".',
    text: `# deploy notes (do not commit)

AWS_ACCESS_KEY_ID=AKIA4T7Q2LMNOPX5Y7Z3
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
DB_URL=postgres://admin:hunter2pass@10.24.8.11:5432/prod
SLACK_TOKEN=xoxb-2847-993102-8KdQ2mPzL0aV
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk
JWT_SECRET=9f8c2a1e5b7d4c6f0a3e8b2d7c1f9a4e

The staging box is 10.24.8.11. Restart nginx after the config change.`
  },
  {
    id: 'clean',
    lang: 'ko',
    title: 'Clean control',
    note: 'No personal data at all. Used to count false positives, not to show off.',
    text: `2026년 12월 9일 운영 회의 메모

참석: 총무팀 전원
안건 1. 3층 회의실 예약 시스템 교체 — 3개 업체 견적 비교 후 12월 3주차 결정.
안건 2. 연말 행사 예산 300만원 배정, 식대는 1인당 3만원 이내.
안건 3. 소방 점검은 12월 21일 오전 10시, 4층 전체 대피 훈련 포함.

다음 회의: 12월 23일 오후 2시. 회의록은 공유 드라이브에 올립니다.`
  },
  {
    id: 'obfuscated',
    lang: 'ko',
    title: 'Obfuscated paste',
    note: 'A number spaced out to dodge filters, with a zero-width character inside.',
    text: `주민번호 확인 부탁드립니다: 9 0 0 1 0 1 - 1 2 3 4 5 6 8
연락처는 010 2847 6613 이고, 메일은 kim\u200b.seoyeon@example.com 입니다.`
  }
];

/* Labelled corpus for the scorecard. Gold lists every entity the document
 * contains, by exact text; the scorer locates each one and compares. */
const CORPUS = [
  {
    id: 'c1',
    title: 'Ticket',
    text: SAMPLES[0].text,
    gold: [
      ['PERSON_KR', '김서연'], ['PHONE_KR', '010-2847-6613'], ['RRN', '900101-1234568'],
      ['ADDRESS_KR', '서울특별시 마포구 월드컵북로 396'], ['CARD', '4532-0151-1283-0366'],
      ['ACCOUNT_KR', '123456-01-789012']
    ]
  },
  {
    id: 'c2',
    title: 'Referral',
    text: SAMPLES[1].text,
    gold: [
      ['PERSON_KR', '박지훈'], ['RRN', '970101-5123451'], ['DOB', '1997-01-01'],
      ['PHONE_KR', '010-3319-7742'], ['PERSON_KR', '박영수'], ['PHONE_KR', '010-8821-0043'],
      ['ADDRESS_KR', '부산광역시 해운대구 센텀로 88']
    ]
  },
  {
    id: 'c3',
    title: 'Student',
    text: SAMPLES[2].text,
    gold: [
      ['PERSON_EN', 'Emily R. Carter'], ['PERSON_EN', 'Marcus Webb'], ['DOB', '2004-03-17'],
      ['STUDENT_ID', '2021-8843-002'], ['EMAIL', 'e.carter@northfield.edu'],
      ['PHONE_INTL', '+1 (415) 555-0142'], ['ADDRESS_US', '1420 Sutter Street'],
      ['SSN', '123-45-6789']
    ]
  },
  {
    id: 'c4',
    title: 'Contract',
    text: SAMPLES[3].text,
    gold: [
      ['BRN', '123-45-67891'], ['PERSON_KR', '이재현'], ['PHONE_KR', '02-3471-8890'],
      ['ACCOUNT_KR', '1002-345-678901'], ['EMAIL', 'jaehyun.lee@hanbit.co.kr']
    ]
  },
  {
    id: 'c5',
    title: 'Deploy notes',
    text: SAMPLES[4].text,
    gold: [
      ['AWS_KEY', 'AKIA4T7Q2LMNOPX5Y7Z3'],
      ['AWS_SECRET', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'],
      ['PASSWORD', 'hunter2pass'], ['IP_PRIVATE', '10.24.8.11'],
      ['SLACK_TOKEN', 'xoxb-2847-993102-8KdQ2mPzL0aV'],
      ['JWT', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk']
    ]
  },
  {
    id: 'c6',
    title: 'Obfuscated',
    text: SAMPLES[6].text,
    gold: [
      ['RRN', '9 0 0 1 0 1 - 1 2 3 4 5 6 8'],
      ['PHONE_KR', '010 2847 6613'], ['EMAIL', 'kim.seoyeon@example.com']
    ]
  },
  {
    id: 'c7',
    title: 'Clean control',
    text: SAMPLES[5].text,
    gold: []
  },
  {
    id: 'c8',
    title: 'Local knowledge',
    text: `문의: 철수에게 전달 부탁드립니다. 계좌는 새마을금고 9002-123-456789 입니다.
주소는 전주시 완산구 효자로 12 이고, 택배는 경비실에 맡겨 주세요.`,
    gold: [
      ['PERSON_KR', '철수'], ['ACCOUNT_KR', '9002-123-456789'], ['ADDRESS_KR', '전주시 완산구 효자로 12']
    ]
  },
  {
    id: 'c9',
    title: 'Placeholder fields',
    text: `담당자: 미정
연락처: 추후 안내
환자: 없음
계약 상대방: 주식회사 대성기계 (대표자: 김도현)`,
    gold: [['PERSON_KR', '김도현']]
  }
];

if (typeof module !== 'undefined') module.exports = { SAMPLES, CORPUS };
if (typeof window !== 'undefined') { window.SAMPLES = SAMPLES; window.CORPUS = CORPUS; }
