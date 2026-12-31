// Inspect only authentication fields supplied by the reader. No network validation.
function authentication(headers, method) {
  const lines = headers.replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/);
  const values = [];
  const result = new RegExp('(?:^|[;\\s])' + method + '\\s*=\\s*([a-z]+)\\b', 'ig');
  for (const line of lines) {
    if (/^Authentication-Results:/i.test(line)) {
      for (const match of line.matchAll(result)) values.push(match[1].toLowerCase());
    }
    if (method === 'spf') {
      const match = /^Received-SPF:\s*([a-z]+)/i.exec(line);
      if (match) values.push(match[1].toLowerCase());
    }
  }
  return values;
}

function hasLookalike({ sender, headers, body }) {
  const from = headers.match(/^From:[^\r\n]*/im)?.[0] || '';
  const domains = Array.from((sender + ' ' + from).matchAll(/@([a-z0-9.-]+)/ig), m => m[1]);
  for (const link of body.match(/https?:\/\/[^\s<>"']+/ig) || []) {
    try { domains.push(new URL(link).hostname); } catch { /* Ignore malformed URLs. */ }
  }
  return domains.some(host => host.toLowerCase().split('.').some(label =>
    /^(?:paypa1|g0[o0]gle|go0gle|micros0ft|app1e|netf1ix)(?:-|$)/.test(label) ||
    /^(?:paypal|google|microsoft|apple|github|amazon|netflix)-[a-z0-9]/.test(label) ||
    /^[a-z]+-(?:secure|login|verify|account|update)$/.test(label)
  ));
}

function totalScore(triggered) {
  return Math.min(100, triggered.reduce((sum, rule) => sum + rule.weight, 0));
}

const CHECKS = [
  {
    id: 'spf',
    name: 'SPF Fail / Softfail',
    weight: 20,
    sev: 'high',
    icon: '📛',
    desc: 'The supplied headers report SPF fail or softfail. Check your mail provider’s original results.',
    run: ({ headers }) => authentication(headers, 'spf').some(v => v === 'fail' || v === 'softfail')
  },
  {
    id: 'dkim',
    name: 'DKIM Failure',
    weight: 18,
    sev: 'high',
    icon: '🔑',
    desc: 'The supplied headers contain a DKIM failure. Missing fields alone are inconclusive.',
    run: ({ headers }) => authentication(headers, 'dkim').includes('fail')
  },
  {
    id: 'dmarc',
    name: 'DMARC Fail',
    weight: 18,
    sev: 'high',
    icon: '🚫',
    desc: 'The supplied headers contain a reported DMARC failure. Confirm it with the receiving mail service.',
    run: ({ headers }) => authentication(headers, 'dmarc').includes('fail')
  },
  {
    id: 'lookalike',
    name: 'Spoofed / Lookalike Domain',
    weight: 25,
    sev: 'high',
    icon: '🎭',
    desc: 'A sender or link domain resembles a brand or uses a suspicious suffix. Verify it independently.',
    run: hasLookalike
  },
  {
    id: 'urgency',
    name: 'Urgency / Scare Tactics',
    weight: 15,
    sev: 'medium',
    icon: '⏰',
    desc: 'Email uses pressure language to push you into acting without thinking.',
    run: ({ body }) => {
      const lower = body.toLowerCase();
      const hits = [
        'immediately', 'urgent', 'act now', 'account suspended', 'verify now',
        'limited time', 'expires', 'unauthorized access', 'suspicious activity',
        'action required', 'confirm your identity', 'failure to',
        'within 24 hours', 'within 48 hours', 'your account will be'
      ].filter(t => lower.includes(t));
      return hits.length >= 2;
    }
  },
  {
    id: 'urls',
    name: 'Suspicious / Shortened URLs',
    weight: 20,
    sev: 'high',
    icon: '🔗',
    desc: 'Contains shortened links, IP-based URLs, or URLs with suspicious keywords.',
    run: ({ body }) =>
      /\b(bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|rb\.gy|cutt\.ly|is\.gd)\b/i.test(body) ||
      /https?:\/\/[^\s]*(-login|-verify|-secure|-account|-update|-confirm)/i.test(body) ||
      /https?:\/\/\d{1,3}(\.\d{1,3}){3}/i.test(body)
  },
  {
    id: 'creds',
    name: 'Credential Harvesting',
    weight: 20,
    sev: 'high',
    icon: '🪤',
    desc: 'Asks for passwords, OTPs, card numbers, or other sensitive information.',
    run: ({ body }) => {
      const lower = body.toLowerCase();
      return [
        'enter your password', 'confirm your password', 'enter your otp',
        'credit card', 'card number', 'social security', 'bank account',
        'enter your pin', 'verify your identity', 'update your payment',
        'billing information', 'provide your details'
      ].some(t => lower.includes(t));
    }
  },
  {
    id: 'replyto',
    name: 'Reply-To Mismatch',
    weight: 12,
    sev: 'medium',
    icon: '↩️',
    desc: 'Reply-To domain differs from the From domain — a common spoofing trick.',
    run: ({ headers }) => {
      const from  = headers.match(/^from:.*?([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-z]{2,}))/im);
      const reply = headers.match(/^reply-to:.*?([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-z]{2,}))/im);
      if (!from || !reply) return false;
      return from[2].toLowerCase() !== reply[2].toLowerCase();
    }
  },
  {
    id: 'greeting',
    name: 'Generic Greeting',
    weight: 8,
    sev: 'low',
    icon: '👤',
    desc: 'Uses "Dear Customer" or similar — legitimate services usually know your name.',
    run: ({ body }) => {
      const lower = body.toLowerCase();
      return ['dear customer', 'dear user', 'dear account holder',
        'dear valued', 'hello user', 'hi customer'].some(g => lower.includes(g));
    }
  },
  {
    id: 'attachment',
    name: 'Dangerous Attachment',
    weight: 15,
    sev: 'medium',
    icon: '📎',
    desc: 'References a file type commonly used to deliver malware.',
    run: ({ body }) => /\.(exe|zip|rar|docm|xlsm|js|vbs|bat|cmd|ps1|iso|img)\b/i.test(body)
  },
  {
    id: 'obfuscation',
    name: 'HTML / Unicode Obfuscation',
    weight: 10,
    sev: 'medium',
    icon: '🧩',
    desc: 'Uses HTML entities or unicode escapes to hide content from filters.',
    run: ({ body }) =>
      /&#x[0-9a-f]+;|&#\d+;|\\u[0-9a-f]{4}/i.test(body) ||
      (body.match(/&#/g) || []).length > 3
  }
];

function verdict(score) {
  if (score >= 70) return { label: 'Likely Phishing', icon: '🚨', color: 'var(--red)',    desc: 'Leave links and attachments unopened. Report through a trusted channel.' };
  if (score >= 40) return { label: 'Suspicious',      icon: '⚠️',  color: 'var(--yellow)', desc: 'Several warning signs. Verify through official channels before doing anything.' };
  if (score >= 15) return { label: 'Low Risk',         icon: '🔎',  color: 'var(--cyan)',   desc: 'Some indicators were found. Verify unexpected requests through a trusted channel.' };
  return                  { label: 'Looks Clean',      icon: '🛡️',  color: 'var(--green)',  desc: 'Few or no indicators detected. This does not prove that the email is safe.' };
}

let lastReport='';
function analyse() {
  const body    = document.getElementById('body').value.trim();
  const headers = document.getElementById('headers').value.trim();
  const sender  = document.getElementById('sender').value.trim();

  if (!body) {
    const ta = document.getElementById('body');
    ta.style.borderColor = 'var(--red)';
    document.getElementById('notice').textContent = 'Enter the message to review first.';
    ta.focus();
    setTimeout(() => ta.style.borderColor = '', 1800);
    return;
  }

  const input = { body, headers, sender };
  const hit = [], miss = [], unknown = [];

  for (const c of CHECKS) {
    if (['spf','dkim','dmarc'].includes(c.id) &&
        !authentication(headers, c.id).some(v => ['fail','softfail','pass'].includes(v))) {
      unknown.push(c);
    } else if (c.id === 'replyto' && (!/^from:.*@/im.test(headers) || !/^reply-to:.*@/im.test(headers))) {
      unknown.push(c);
    } else {
      (c.run(input) ? hit : miss).push(c);
    }
  }

  const score = totalScore(hit);
  const v = verdict(score);

  lastReport=reportText(score,v,hit,unknown);
  const sum=hit.reduce((n,c)=>n+c.weight,0);
  document.getElementById('math').textContent = hit.length + ' of 11 rules triggered · ' + unknown.length +
    ' unknown · ' + sum + ' points' + (sum>100 ? ' capped at 100' : '') + '. This score is not a probability.';
  render(score, v, hit, miss, unknown);
  document.getElementById('verdict').focus();
}

let ringTimer, countTimer;
function stopAnimation() {
  clearTimeout(ringTimer);
  clearInterval(countTimer);
}

function render(score, v, hit, miss, unknown) {
  stopAnimation();
  document.getElementById('inputView').classList.add('hidden');
  document.getElementById('resultsView').classList.remove('hidden');

  // score ring  (circumference = 2π × 42 ≈ 264)
  const ring = document.getElementById('ringFill');
  ringTimer = setTimeout(() => {
    ring.style.strokeDashoffset = 264 - (score / 100) * 264;
    ring.style.stroke = v.color;
  }, 60);

  // counter
  const el = document.getElementById('scoreNum');
  el.style.color = v.color;
  el.textContent = '0';
  let n = 0;
  const step = Math.max(1, Math.ceil(score / 40));
  countTimer = setInterval(() => {
    n = Math.min(n + step, score);
    el.textContent = n;
    if (n >= score) clearInterval(countTimer);
  }, 18);

  document.getElementById('verdictIcon').textContent  = v.icon;
  document.getElementById('verdictLabel').textContent = v.label;
  document.getElementById('verdictLabel').style.color = v.color;
  document.getElementById('verdictDesc').textContent  = v.desc;

  // triggered cards
  document.getElementById('tCount').textContent = hit.length;
  const cardList = document.getElementById('triggeredList');
  cardList.innerHTML = hit.length
    ? ''
    : '<p style="font-size:13px;color:var(--muted)">None triggered.</p>';

  hit.forEach((c, i) => {
    const d = document.createElement('div');
    d.className = `card ${c.sev}`;
    d.style.animationDelay = `${i * 0.05}s`;
    d.innerHTML = `<div class="card-icon">${c.icon}</div>
      <div><div class="card-name">${c.name}</div>
      <div class="card-desc">${c.desc}</div></div>`;
    cardList.appendChild(d);
  });

  // all indicators
  const allList = document.getElementById('allList');
  allList.innerHTML = '';
  [...hit, ...miss, ...unknown].forEach((c, i) => {
    const isHit = hit.includes(c);
    const state = isHit ? 'hit' : unknown.includes(c) ? 'unknown' : 'clear';
    const row = document.createElement('div');
    row.className = 'ind-row';
    row.style.animationDelay = `${i * 0.025}s`;
    row.innerHTML = `
      <div class="dot ${state}"></div>
      <span class="ind-name">${c.icon} ${c.name}</span>
      <span class="ind-pts">${isHit ? "+" + c.weight : "0"}pt</span>
      <span class="tag ${state}">${isHit ? 'triggered' : state === 'unknown' ? 'unknown' : 'no flag'}</span>`;
    allList.appendChild(row);
  });
}

function reset() {
  stopAnimation();
  lastReport='';
  document.getElementById('notice').textContent = '';
  document.getElementById('body').value    = '';
  document.getElementById('headers').value = '';
  document.getElementById('sender').value  = '';
  document.getElementById('resultsView').classList.add('hidden');
  document.getElementById('inputView').classList.remove('hidden');
  document.getElementById('ringFill').style.strokeDashoffset = '264';
  document.getElementById('scoreNum').textContent = '0';
}

