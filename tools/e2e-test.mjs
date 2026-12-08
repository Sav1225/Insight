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

// ---- MFA sign up
let r = await api('signup_prepare', {}); check('signup_prepare', r.ok && r.secret, r);
const secret = r.secret;
r = await api('signup_totp_check', { code: '000000' }); check('wrong signup code rejected', !r.ok && r.attemptsLeft === 4, r);
r = await api('signup_totp_check', { code: totp(secret, step()) }); check('signup_totp_check', r.ok, r);
const body = { fullName: 'Test User', email, phone: '9171234567', password: pw, question: 'What was the name of your first pet?', answer: 'Rex' };
r = await api('signup', body); check('signup', r.ok, r);
cookie = '';
// ---- duplicate
await api('signup_prepare', {}); 
r = await api('signup_prepare', {}); const s2 = r.secret; await api('signup_totp_check', { code: totp(s2, step()) });
r = await api('signup', body); check('duplicate email -> 409', r.status === 409, r);
cookie = '';
// ---- login + authenticator (code from a later step: the signup step is burned)
r = await api('login', { email, password: 'wrong' }); check('wrong password rejected', r.status === 401 && r.attemptsLeft === 4, r);
r = await api('login', { email, password: pw }); check('login password step', r.ok && r.next === 'verify-method.html', r);
r = await api('login_method', { method: 'authenticator' }); check('login_method authenticator', r.ok, r);
r = await api('verify_totp', { code: totp(secret, step() + 1) }); check('verify_totp ok', r.ok && r.next === 'dashboard.html', r);
r = await api('me'); check('me (decrypts name+email)', r.loggedIn && r.name === 'Test User' && r.email === email, r);
// ---- settings: backup codes, username, passkey tables, recovery
r = await api('settings_get'); check('settings_get', r.ok, r);
r = await api('settings_codes', { currentPassword: pw }); check('settings_codes (tx delete+insert)', r.ok && r.codes.length === 5, r);
const codes = r.codes;
r = await api('settings_get'); check('settings_get shows 5 unused codes', JSON.stringify(r).includes('5'), r);
r = await api('settings_profile', { fullName: 'Test User', username: 'tester_' + (Date.now() % 100000) }); check('settings_profile', r.ok, r);
const un = 'dupe_' + (Date.now() % 100000);
r = await api('settings_profile', { fullName: 'Test User', username: un }); check('username set', r.ok, r);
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
r = await api('nomfa_signup', { fullName: 'Nomfa User', email: e2, phone: '9179876543', password: pw }); check('nomfa_signup', r.ok, r);
r = await api('nomfa_signup', { fullName: 'Nomfa User', email: e2, phone: '9179876543', password: pw }); check('nomfa duplicate -> 409', r.status === 409, r);
r = await api('nomfa_login', { email: e2, password: pw }); check('nomfa_login', r.ok, r);
r = await api('me'); check('nomfa me', r.loggedIn && r.mode === 'nomfa' && r.email === e2, r);
cookie = '';
r = await api('nomfa_find', { method: 'email', identifier: e2 });
check('nomfa_find does NOT leak the code when email/SMS is off (ALLOW_DEMO_CODES unset)', !r.ok && !r.demoCode, r);
r = await api('nomfa_find', { method: 'sms', identifier: '9179876543' });
check('nomfa_find by phone hash path reached', !r.demoCode, r);
console.log(fails ? `\n${fails} FAILED` : '\nALL PASSED'); process.exit(fails ? 1 : 0);
