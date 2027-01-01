const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const vm = require('node:vm');
const context = vm.createContext({ URL, atob, TextDecoder });
const { checks, verdict } = vm.runInContext(
  fs.readFileSync(__dirname + '/analyser.js', 'utf8') + '\n;({ checks: CHECKS, verdict })', context
);
function flagged(body, headers = '', sender = '') {
  const input = { body, headers, sender };
  return Array.from(checks.filter(c => c.run(input)), c => c.id);
}

test('plain text, normal brand names and missing headers do not imply failure', () => {
  assert.deepEqual(flagged('Microsoft, Google, Netflix. See you for lunch.', '', 'team@google.com'), []);
  assert.deepEqual(flagged('See you soon', 'From: hello@example.org'), []);
});
test('authentication summaries accept folded lines and do not assume a missing signature', () => {
  assert.deepEqual(flagged('Lunch', 'Authentication-Results: mx.example.org;\r\n  dkim=pass; spf=pass; dmarc=pass'), []);
  assert.deepEqual(flagged('Lunch', 'Authentication-Results: mail.example;\n  spf = softfail; dkim=fail; dmarc=fail'), ['spf','dkim','dmarc']);
  assert.deepEqual(flagged('Lunch', 'Received-SPF: fail'), ['spf']);
});
test('reporting words in a subject line is not authentication evidence', () => {
  assert.deepEqual(flagged('Example', 'Subject: Article about dmarc=fail and dkim=fail'), []);
});
test('domain check uses address and URL hosts rather than unrelated text', () => {
  assert.ok(flagged('Lunch', '', 'Help <help@g00gle.example>').includes('lookalike'));
  assert.ok(flagged('https://github-secure.example').includes('lookalike'));
  assert.deepEqual(flagged('https://example.org/news/google', '', 'Support <support@microsoft.com>'), []);
});
test('weights remain distinct, score is capped and verdict boundaries stay stable', () => {
  assert.equal(checks.length,11);
  const x = flagged('Dear customer, URGENT. Act now. https://bit.ly/example https://bit.ly/example');
  assert.equal(checks.filter(c => x.includes(c.id)).reduce((sum,c) => sum + c.weight,0),43);
  assert.equal(vm.runInContext('totalScore(CHECKS)',context),100);
  assert.deepEqual([14,15,39,40,69,70,100].map(n => verdict(n).label),
    ['Looks Clean','Low Risk','Low Risk','Suspicious','Suspicious','Likely Phishing','Likely Phishing']);
});

const {parseMail,reportText} = vm.runInContext(
  fs.readFileSync(__dirname+'/intake.js','utf8')+'\n;({parseMail,reportText})',context);
test('plain EML imports separate headers, preserve paragraphs and handle folded sender',()=>{
  const input=parseMail('From: Kai\r\n <kai@example.org>\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nFirst\r\n\r\nSecond',true);
  assert.equal(input.sender,'Kai <kai@example.org>');
  assert.equal(input.body,'First\n\nSecond');
  assert.equal(parseMail('Plain text',false).headers,'');
});
test('decline HTML, binary, malformed and unsupported encodings',()=>{
  for (const type of ['Content-Type: text/html','Content-Type: multipart/alternative','Content-Transfer-Encoding: base64','Content-Disposition: attachment'])
    assert.throws(()=>parseMail(type+'\n\nBody',true));
  assert.throws(()=>parseMail('Invalid',true));
  assert.throws(()=>parseMail('A\0B',false));
});
test('export contains rule labels only and never includes source mail',()=>{
  const secret='test-marker@example.org';
  const sample={body:'Dear customer, '+secret,sender:secret,headers:'From: '+secret};
  const report=reportText(8,verdict(8),checks.filter(c=>c.run(sample)),[]);
  assert.ok(report.includes('Generic Greeting'));
  assert.ok(!report.includes(secret) && !report.includes('Dear customer'));
});

test('multipart fixture selects the decoded message without markup or attachments',()=>{
  const mail=parseMail(fs.readFileSync(__dirname+'/examples/meeting.eml','utf8'),true);
  assert.equal(mail.body,'Meet at the Café at noon.');
  assert.deepEqual(flagged(mail.body,mail.headers,mail.sender),[]);
  assert.equal(mail.sender,'Kai <kai@example.org>');
});
test('Base64, soft line breaks and invalid bytes',()=>{
  const header='Content-Transfer-Encoding: ';
  assert.equal(parseMail(header+'base64\n\nSGVsbG8=',true).body,'Hello');
  assert.equal(parseMail(header+'quoted-printable\n\nco=\nffee',true).body,'coffee');
  for(const raw of ['base64\n\n/w==','quoted-printable\n\n=00','quoted-printable\n\n=oops'])assert.throws(()=>parseMail(header+raw,true));
});
test('attachments before the body are skipped and incomplete multipart input is declined',()=>{
  const raw='Content-Type: multipart/mixed; boundary=a\n\n--a\nContent-Type: text/plain; name=x\n\nIgnored\n--a\nContent-Type: text/plain\n\nVisible\n--a--';
  assert.equal(parseMail(raw,true).body,'Visible');
  assert.throws(()=>parseMail(raw.slice(0,-5),true));
});
