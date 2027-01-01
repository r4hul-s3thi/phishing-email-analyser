'use strict';

// Never render imported markup. Accept only ordinary UTF-8 or ASCII plain text.
// Pick a single inline text body. Never open links, render HTML or decode attachments.
function readablePart(fields, body, depth=0, budget={count:0}) {
  if (++budget.count > 64 || depth > 5) throw Error('This email is too complex. Paste its visible text.');
  const field = name => fields.split('\n').find(s=>s.toLowerCase().startsWith(name+':'))?.slice(name.length+1).trim() || '';
  const type=field('content-type')||'text/plain';
  const disposition=field('content-disposition');
  if (/^attachment\b/i.test(disposition) || /;\s*(?:file)?name\*?\s*=/i.test(type+';'+disposition)) return null;
  if (/^multipart\/(alternative|related|mixed)\b/i.test(type)) {
    const match=type.match(/;\s*boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
    const boundary=match?.[1]||match?.[2];
    if (!boundary || boundary.length>70) return null;
    const marker='--'+boundary;
    let part=null, result=null;
    for (const line of body.split('\n')) {
      const delimiter=line.trimEnd();
      if (delimiter!==marker && delimiter!==marker+'--') {
        if(part && !result) part.push(line);
        continue;
      }
      if (part && !result) {
        const raw=part.join('\n');
        const at=raw.startsWith('\n')?0:raw.indexOf('\n\n');
        if(at>=0) result=readablePart(raw.slice(0,at).replace(/\n[ \t]+/g,' '),raw.slice(at+(at?2:1)),depth+1,budget);
      }
      if(delimiter===marker+'--') return result;
      part=[];
    }
    return null;
  }
  if (!/^text\/plain(?:\s*;|$)/i.test(type)) return null;
  const charset=type.match(/charset\s*=\s*["']?([^;"'\s]+)/i)?.[1] || 'utf-8';
  if(!/^(utf-?8|us-ascii|ascii)$/i.test(charset)) return null;
  const encoding=(field('content-transfer-encoding')||'7bit').toLowerCase();
  try {
    if (encoding==='base64' || encoding==='quoted-printable') {
      if (encoding==='quoted-printable' && /=(?!\n|[a-f0-9]{2})|[^\x00-\x7f]/i.test(body)) return null;
      const bytes=encoding==='base64' ? atob(body.replace(/\s/g,'')) :
        body.replace(/=\n/g,'').replace(/=([a-f0-9]{2})/gi,(_,hex)=>String.fromCharCode(parseInt(hex,16)));
      body=new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(bytes,c=>c.charCodeAt(0)));
    } else if (!['7bit','8bit'].includes(encoding)) return null;
  } catch { return null; }
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]/.test(body)) return null;
  return body.replace(/\r\n?/g,'\n').trim()||null;
}

function parseMail(raw, eml) {
  const text = raw.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  if (!text.trim() || text.includes('\0') || text.includes('\uFFFD'))
    throw Error('Choose a readable UTF-8 plain text message.');
  if (!eml) return { body:text.trim(), headers:'', sender:'' };
  const split = text.indexOf('\n\n');
  if (split < 1) throw Error('This email is missing a header or message. Paste the visible text instead.');
  const headers = text.slice(0,split);
  const fields = headers.replace(/\n[ \t]+/g,' ');
  const body=readablePart(fields,text.slice(split+2));
  if(!body) throw Error('No supported inline plain text found. Paste the visible message and headers instead.');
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
  for (const id of ['body','headers','sender']) $(id).addEventListener('input',()=>{serial++;});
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
      notice('Only plain text is included. HTML and attachments are skipped. Check the fields before analysing.');
    } catch(e){ if (current===serial) notice(e.message); }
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
