'use strict';

// Never render imported markup. Accept only ordinary UTF-8 or ASCII plain text.
function parseMail(raw, eml) {
  const text = raw.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  if (!text.trim() || text.includes('\0') || text.includes('\uFFFD'))
    throw Error('Choose a readable UTF-8 plain text message.');
  if (!eml) return { body:text.trim(), headers:'', sender:'' };
  const split = text.indexOf('\n\n');
  if (split < 1) throw Error('This email is missing a header or message. Paste the visible text instead.');
  const headers = text.slice(0,split);
  const fields = headers.replace(/\n[ \t]+/g,' ');
  const body = text.slice(split + 2).trim();
  const type = fields.match(/^content-type:\s*([^\n]*)/im)?.[1] || 'text/plain';
  const encoding = fields.match(/^content-transfer-encoding:\s*([^\n]*)/im)?.[1].trim() || '7bit';
  const charset = type.match(/charset\s*=\s*["']?([^;"'\s]+)/i)?.[1] || 'utf-8';
  if (!/^text\/plain(?:\s*;|\s*$)/i.test(type) || !/^(7bit|8bit)$/i.test(encoding) ||
      !/^(utf-?8|us-ascii|ascii)$/i.test(charset) || !body || /^content-disposition:\s*attachment/im.test(fields))
    throw Error('Use a plain-text email. For HTML, multipart or encoded mail, paste only the visible text and headers.');
  return { headers, body, sender:fields.match(/^from:[ \t]*([^\n]*)/im)?.[1].trim() || '' };
}

function reportText(score, verdict, hits, unknown) {
  return ['PhishGuard   /   Local email review', '', 'Risk score  ' + score + ' / 100',
    'Assessment  ' + verdict.label, verdict.desc, '', 'Flags',
    ...(hits.length ? hits.map(rule => '+ ' + rule.weight + '   ' + rule.name) : ['No flags']),
    '', 'Unknown results', ...(unknown.length ? unknown.map(c=>c.name) : ['None']),
    '', 'This report contains rule names and scores only. Verify unexpected requests independently.',
    'The score is capped at 100 and does not represent a probability. Header results are unverified.'].join('\n');
}

const examples = {
  meeting: {sender:'Kai <kai@example.org>',headers:'From: Kai <kai@example.org>\nAuthentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass',
    body:'Hi Dev, can we move tomorrow’s Google Meet to noon? The new sketches are in the team folder.'},
  alert: {sender:'Accounts <desk@studio.example>',headers:'From: desk@studio.example\nReply-To: review@inbox.example\nAuthentication-Results: mx.example.org; spf=fail; dkim=fail; dmarc=fail',
    body:'Dear customer, urgent. Act now. Please confirm your password and update your payment details.'}
};
if (typeof document !== 'undefined') {
  const $ = id => document.getElementById(id);
  const notice = text => { $('notice').textContent=text; };
  let serial=0;
  function fill(data) {
    for (const key of ['body','headers','sender']) $(key).value=data[key];
    $('body').focus();
  }
  for (const button of document.querySelectorAll('[data-sample]')) button.onclick=()=>{
    serial++;
    fill(examples[button.dataset.sample]);
    notice('Fictional sample loaded. You can edit it before analysing.');
  };
  $('load').onclick=()=>$('mailFile').click();
  $('mailFile').onchange=async event=>{
    const file=event.target.files[0];
    if (!file) return;
    event.target.value='';
    const current=++serial;
    try{
      if (file.size>524288 || !/\.(txt|eml)$/i.test(file.name)) throw Error('Choose a .txt or .eml file up to 512 KiB.');
      const raw = await file.text();
      if (current!==serial) return;
      fill(parseMail(raw,/\.eml$/i.test(file.name)));
      notice('Read on this device. Check the fields before analysing.');
    } catch(e){ notice(e.message); }
  };
  $('edit').onclick=()=>{
    stopAnimation();
    $('resultsView').classList.add('hidden');
    $('inputView').classList.remove('hidden');
    $('body').focus();
  };
  $('clear').onclick=()=>{ serial++; reset(); $('body').focus(); };
  $('saveReport').onclick=()=>{
    const a = document.createElement('a');
    a.download='PhishGuard-review.txt';
    a.href=URL.createObjectURL(new Blob([lastReport],{type:'text/plain;charset=utf-8'}));
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),20000);
  };
}
