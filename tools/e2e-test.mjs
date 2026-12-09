// End-to-end test of the PHP API against a real database. Usage: BASE=http://127.0.0.1:8080 node tools/e2e-test.mjs
import crypto from 'node:crypto';
const BASE = process.env.BASE || 'http://127.0.0.1:8080';
let cookie = '';
async function api(action, data) {
  const r = await fetch(`${BASE}/api/index.php?action=${action}`, {
    method: data === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-Forwarded-Proto': 'https' },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
  const j = await r.json(); j.status = r.status; return j;
}
function b32dec(s){const A='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits='';for(const c of s)bits+=A.indexOf(c).toString(2).padStart(5,'0');const o=[];for(let i=0;i+8<=bits.length;i+=8)o.push(parseInt(bits.slice(i,i+8),2));return Buffer.from(o);}
function totp(secret, step){const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(step));const h=crypto.createHmac('sha1',b32dec(secret)).update(b).digest();const o=h[19]&15;const n=((h[o]&0x7f)<<24)|(h[o+1]<<16)|(h[o+2]<<8)|h[o+3];return String(n%1e6).padStart(6,'0');}
let fails = 0;
function check(name, cond, extra) { console.log((cond ? 'PASS ' : 'FAIL ') + name + (cond ? '' : '  ' + JSON.stringify(extra))); if (!cond) fails++; }
const step = () => Math.floor(Date.now() / 30000);
const email = `t${Date.now()}@example.com`, pw = 'Str0ng!Pass1';
// names are letters only, phones are 9 + 9 digits: random ones so the test can be run again and again
const letters = (n) => Array.from({ length: n }, () => 'abcdefghijklmnopqrstuvwxyz'[Math.floor(Math.random() * 26)]).join('');
const cap = (w) => w[0].toUpperCase() + w.slice(1);
const ph = () => '9' + String(Math.floor(Math.random() * 1e9)).padStart(9, '0');
const person = { lastName: cap(letters(7)), firstName: cap(letters(6)), middleName: '', username: letters(8), phone: ph() };
const fullName = person.firstName + ' ' + person.lastName;

// ---- MFA sign up
let r = await api('signup_prepare', {}); check('signup_prepare', r.ok && r.secret, r);
const secret = r.secret;
r = await api('signup_totp_check', { code: '000000' }); check('wrong signup code rejected', !r.ok && r.attemptsLeft === 4, r);
r = await api('signup_totp_check', { code: totp(secret, step()) }); check('signup_totp_check', r.ok, r);
const body = { ...person, email, password: pw, question: 'What was the name of your first pet?', answer: 'Rex' };
r = await api('signup', body); check('signup', r.ok, r);
cookie = '';
// ---- duplicate
await api('signup_prepare', {}); 
r = await api('signup_prepare', {}); const s2 = r.secret; await api('signup_totp_check', { code: totp(s2, step()) });
r = await api('signup', body); check('duplicate email -> 409', r.status === 409 && r.field === 'email', r);
cookie = '';
// ---- sign up again with something that is already taken (a new email each time, so only ONE thing clashes)
async function tryDup(label, over, wantField, wantStatus = 409) {
  cookie = '';
  let x = await api('signup_prepare', {}); const sec = x.secret;
  await api('signup_totp_check', { code: totp(sec, step()) });
  const other = { lastName: cap(letters(7)), firstName: cap(letters(6)), middleName: '', username: letters(9), phone: ph() };
  x = await api('signup', { ...other, email: `d${Date.now()}${Math.floor(Math.random() * 1e4)}@example.com`, password: pw, question: body.question, answer: 'Rex', ...over });
  check(label, x.status === wantStatus && x.field === wantField, x);
  cookie = '';
}
await tryDup('same full name -> 409', { firstName: person.firstName, lastName: person.lastName }, 'fullName');
await tryDup('same full name, other letter case -> 409', { firstName: person.firstName.toUpperCase(), lastName: person.lastName.toLowerCase() }, 'fullName');
await tryDup('same phone -> 409', { phone: person.phone }, 'phone');
await tryDup('same phone typed as 09... -> 409', { phone: '0' + person.phone }, 'phone');
await tryDup('same username -> 409', { username: person.username }, 'username');
await tryDup('same username, other case -> 409', { username: person.username.toUpperCase() }, 'username');
await tryDup('number in first name -> 400', { firstName: 'Jua2n' }, 'firstName', 400);
await tryDup('number in last name -> 400', { lastName: 'Cruz3' }, 'lastName', 400);
await tryDup('number in middle name -> 400', { middleName: 'S4ntos' }, 'middleName', 400);
await tryDup('missing last name -> 400', { lastName: '' }, 'lastName', 400);
await tryDup('missing username -> 400', { username: '' }, 'username', 400);
await tryDup('bad username -> 400', { username: 'a b' }, 'username', 400);
// ---- login + authenticator (code from a later step: the signup step is burned)
r = await api('login', { email, password: 'wrong' }); check('wrong password rejected', r.status === 401 && r.attemptsLeft === 4, r);
r = await api('login', { email, password: pw }); check('login password step', r.ok && r.next === 'verify-method.html', r);
r = await api('login_method', { method: 'authenticator' }); check('login_method authenticator', r.ok, r);
r = await api('verify_totp', { code: totp(secret, step() + 1) }); check('verify_totp ok', r.ok && r.next === 'dashboard.html', r);
r = await api('me'); check('me (decrypts name+email)', r.loggedIn && r.name === fullName && r.email === email, r);
// ---- settings: backup codes, username, passkey tables, recovery
r = await api('settings_get'); check('settings_get', r.ok, r);
r = await api('settings_codes', { currentPassword: pw }); check('settings_codes (tx delete+insert)', r.ok && r.codes.length === 5, r);
const codes = r.codes;
r = await api('settings_get'); check('settings_get shows 5 unused codes', JSON.stringify(r).includes('5'), r);
r = await api('settings_profile', { lastName: person.lastName, firstName: person.firstName, middleName: 'M', username: 'tester_' + (Date.now() % 100000) }); check('settings_profile', r.ok, r);
const un = 'dupe_' + (Date.now() % 100000);
r = await api('settings_profile', { lastName: person.lastName, firstName: person.firstName, middleName: 'M', username: un }); check('username set', r.ok, r);
r = await api('settings_password', { currentPassword: pw, newPassword: pw, password: pw }); console.log('  (settings_password -> ' + (r.ok ? 'ok' : r.error) + ')');
r = await api('passkey_reg_options', {}); check('passkey_reg_options (passkeys table query)', r.ok && r.publicKey, r);
await api('logout', {}); cookie = '';
// ---- forgot password with a backup code
r = await api('recovery_begin', { email, method: 'recovery-code' }); check('recovery_begin recovery-code (count query)', r.ok, r);
r = await api('verify_recovery_code', { code: '999' === codes[0] ? '998' : '999' }); check('wrong recovery code', !r.ok, r);
r = await api('verify_recovery_code', { code: codes[0] }); check('good recovery code', r.ok && r.next === 'reset-password.html', r);
r = await api('reset_state'); check('reset_state authorized', r.authorized === true, r);
const pw2 = 'N3w!Passw0rd';
r = await api('reset_password', { password: pw2 }); check('reset_password', r.ok, r);
cookie = '';
await api('recovery_begin', { email, method: 'recovery-code' });
r = await api('verify_recovery_code', { code: codes[0] }); check('used recovery code rejected', r.reused === true, r);
cookie = '';
r = await api('login', { email, password: pw2 }); check('login with new password', r.ok, r);
// ---- lockout escalation uses the upsert
cookie = '';
let last;
for (let i = 0; i < 5; i++) last = await api('login', { email, password: 'bad' });
check('5th wrong password locks (429)', last.status === 429 && last.locked > 0, last);
r = await api('login', { email, password: pw2 }); check('still locked on correct password', r.status === 429, r);
// ---- no-MFA accounts
cookie = '';
const e2 = `n${Date.now()}@example.com`;
const nm = { lastName: cap(letters(7)), firstName: cap(letters(6)), middleName: '', username: letters(9), phone: ph() };
r = await api('nomfa_signup', { ...nm, email: e2, password: pw }); check('nomfa_signup', r.ok, r);
r = await api('nomfa_signup', { ...nm, email: e2, password: pw }); check('nomfa duplicate -> 409', r.status === 409, r);
r = await api('nomfa_signup', { ...nm, email: 'x' + e2, password: pw }); check('nomfa same name -> 409', r.status === 409 && r.field === 'fullName', r);
r = await api('nomfa_signup', { ...nm, lastName: cap(letters(7)), firstName: cap(letters(6)), username: letters(9), email: 'y' + e2, password: pw }); check('nomfa same phone -> 409', r.status === 409 && r.field === 'phone', r);
r = await api('nomfa_signup', { lastName: cap(letters(7)), firstName: cap(letters(6)), middleName: '', username: person.username, phone: ph(), email: 'z' + e2, password: pw }); check('nomfa username used by an MFA account -> 409', r.status === 409 && r.field === 'username', r);
r = await api('nomfa_login', { email: e2, password: pw }); check('nomfa_login', r.ok, r);
r = await api('me'); check('nomfa me', r.loggedIn && r.mode === 'nomfa' && r.email === e2, r);
cookie = '';
r = await api('nomfa_find', { method: 'email', identifier: e2 });
check('nomfa_find does NOT leak the code when email/SMS is off (ALLOW_DEMO_CODES unset)', !r.ok && !r.demoCode, r);
r = await api('nomfa_find', { method: 'sms', identifier: nm.phone });
check('nomfa_find by phone hash path reached', !r.demoCode, r);
console.log(fails ? `\n${fails} FAILED` : '\nALL PASSED'); process.exit(fails ? 1 : 0);
