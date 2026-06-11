// ─── Utilitários base ─────────────────────────────────────────────────────────
const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);

const readJson = (key, fallback) => {
  try { const r = localStorage.getItem(key); return r ? JSON.parse(r) : fallback; }
  catch { localStorage.removeItem(key); return fallback; }
};
const writeJson = (key, value) => {
  try { localStorage.setItem(key, JSON.stringify(value)); return true; }
  catch { return false; }
};

// ─── Segurança: hash SHA-256 ──────────────────────────────────────────────────
async function hashPassword(password) {
  const encoded = new TextEncoder().encode(password);
  const hashBuffer = await crypto.subtle.digest('SHA-256', encoded);
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ─── Token de sessão ──────────────────────────────────────────────────────────
function generateSessionToken() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function validateSession() {
  const session = readJson('lm_user', null);
  if (!session || !session.sessionToken) return false;
  const acc = accounts().find(a => normalizedEmail(a.email) === normalizedEmail(session.email));
  if (!acc) return false;
  if (acc.sessionToken !== session.sessionToken) return false;
  if (!acc.permanent && acc.expiresAt && new Date(acc.expiresAt) < new Date()) return false;
  return true;
}

// ─── Conta ADM ────────────────────────────────────────────────────────────────
const ADM_EMAIL    = 'suporte@lumie.com';
const ADM_KEY      = 'LUMIE-ADM-0000-0000-0000';
const ADM_PASS_RAW = '1076ks.mn';

function isAdmUser(email) { return normalizedEmail(email) === normalizedEmail(ADM_EMAIL); }

async function ensureAdmAccount() {
  const list = accounts();
  const exists = list.find(a => normalizedEmail(a.email) === normalizedEmail(ADM_EMAIL));
  if (exists) return;
  const passHash = await hashPassword(ADM_PASS_RAW);
  const sessionToken = generateSessionToken();
  list.push({ name:'Suporte Lumié', email:normalizedEmail(ADM_EMAIL), passHash, key:ADM_KEY, active:true, plan:'ADM', permanent:true, moduleLimit:8, activatedAt:new Date().toISOString(), expiresAt:null, sessionToken, isAdm:true });
  setAccounts(list); markKeyUsed(ADM_KEY);
}
ensureAdmAccount();

// ─── Keys ─────────────────────────────────────────────────────────────────────
function generateKey(planType) {
  const prefix = planType === 'permanent' ? 'LUMIE-VIT' : 'LUMIE-SEM';
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  const random = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  return `${prefix}-${random.slice(0,4)}-${random.slice(4,8)}-${random.slice(8,12)}`;
}
const usedKeys = () => readJson('lm_used_keys', []);
const markKeyUsed = (key) => { const l = usedKeys(); if (!l.includes(key)) l.push(key); writeJson('lm_used_keys', l); };
const isKeyAlreadyUsed = (key) => usedKeys().includes(key);

const PLANS = {
  weekly:    { plan:'Key Semanal',    days:7,  permanent:false, moduleLimit:8 },
  permanent: { plan:'Key Permanente', days:0,  permanent:true,  moduleLimit:8 }
};
function isValidKeyFormat(key) {
  if (key === ADM_KEY) return true;
  return /^LUMIE-(VIT|SEM)-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/.test(key);
}

// ─── Contas ───────────────────────────────────────────────────────────────────
const accounts = () => readJson('lm_accounts', []);
const setAccounts = (v) => writeJson('lm_accounts', v);
const normalizedEmail = (e) => String(e || '').trim().toLowerCase();

function resetStudentState() {
  ['lm_profile','lm_lessons','lm_weekly','lm_gender','lm_course_done','lm_daily','lm_journey'].forEach(k => localStorage.removeItem(k));
}
function setCurrentUser(account) {
  const current = readJson('lm_user', {});
  if (current.email && normalizedEmail(current.email) !== normalizedEmail(account.email)) resetStudentState();
  writeJson('lm_user', account);
}

// ─── Registro / Login ─────────────────────────────────────────────────────────
async function activateAccount({ name, email, password, key }) {
  if (!name || !email || !password) return { ok:false, msg:'Preencha todos os campos.' };
  if (password.length < 6) return { ok:false, msg:'Senha muito curta. Mínimo 6 caracteres.' };
  if (!isValidKeyFormat(key)) return { ok:false, msg:'Chave inválida. Gere uma key pelo painel de planos.' };
  if (isKeyAlreadyUsed(key)) return { ok:false, msg:'Esta chave já foi utilizada. Cada key ativa apenas uma conta.' };
  const planType = key.startsWith('LUMIE-VIT') ? 'permanent' : 'weekly';
  const access = PLANS[planType];
  const list = accounts();
  const existingByEmail = list.find(a => normalizedEmail(a.email) === normalizedEmail(email));
  if (existingByEmail && existingByEmail.key !== key) return { ok:false, msg:'Este email já possui uma conta ativa com outra chave.' };
  const passHash = await hashPassword(password);
  const sessionToken = generateSessionToken();
  const activatedAt = new Date().toISOString();
  const expiresAt = access.permanent ? null : new Date(Date.now() + access.days * 86400000).toISOString();
  const account = { name, email:normalizedEmail(email), passHash, key, active:true, ...access, activatedAt, expiresAt, sessionToken };
  const idx = list.findIndex(a => normalizedEmail(a.email) === normalizedEmail(email));
  if (idx >= 0) list[idx] = account; else list.push(account);
  setAccounts(list); markKeyUsed(key); writeJson('lm_user', { ...account });
  return { ok:true };
}

async function login(email, password) {
  await ensureAdmAccount();
  if (isAdmUser(email)) {
    if (password !== ADM_PASS_RAW) return { ok:false, msg:'Email ou senha incorretos.' };
    const list = accounts();
    const sessionToken = generateSessionToken();
    const admIdx = list.findIndex(a => normalizedEmail(a.email) === normalizedEmail(ADM_EMAIL));
    if (admIdx >= 0) { list[admIdx].sessionToken = sessionToken; setAccounts(list); writeJson('lm_user', { ...list[admIdx] }); }
    else {
      const passHash = await hashPassword(ADM_PASS_RAW);
      const admAccount = { name:'Suporte Lumié', email:normalizedEmail(ADM_EMAIL), passHash, key:ADM_KEY, active:true, plan:'ADM', permanent:true, moduleLimit:8, activatedAt:new Date().toISOString(), expiresAt:null, sessionToken, isAdm:true };
      list.push(admAccount); setAccounts(list); writeJson('lm_user', { ...admAccount });
    }
    return { ok:true, redirect:'adm.html' };
  }
  const passHash = await hashPassword(password);
  const list = accounts();
  const acc = list.find(a => normalizedEmail(a.email) === normalizedEmail(email) && a.passHash === passHash);
  if (!acc) return { ok:false, msg:'Email ou senha incorretos.' };
  if (!acc.permanent && acc.expiresAt && new Date(acc.expiresAt) < new Date()) return { ok:false, msg:'Sua key expirou. Adquira um novo plano.' };
  const sessionToken = generateSessionToken();
  acc.sessionToken = sessionToken;
  const idx = list.findIndex(a => normalizedEmail(a.email) === normalizedEmail(email));
  list[idx] = acc; setAccounts(list); writeJson('lm_user', { ...acc });
  return { ok:true, redirect:'dashboard.html' };
}

// ─── Modais de compra / login ─────────────────────────────────────────────────
const loginModal = $('#loginModal');
const paidModal  = $('#paidModal');

$$('[data-open-login]').forEach(btn => btn.addEventListener('click', () => {
  const key = $('#generatedKey')?.textContent?.trim();
  if (key && isValidKeyFormat(key) && $('#regKey')) $('#regKey').value = key;
  paidModal?.close(); loginModal?.showModal();
}));
$$('[data-buy]').forEach(btn => btn.addEventListener('click', () => {
  const planType = btn.dataset.buy, access = PLANS[planType];
  if (!access) return;
  const key = generateKey(planType);
  $('#generatedKey').textContent = key;
  $('#generatedPlan').textContent = access.permanent ? `${access.plan} - acesso vitalício` : `${access.plan} - ${access.days} dias`;
  if ($('#regKey')) $('#regKey').value = key;
  paidModal?.showModal();
}));

// ─── Menu ─────────────────────────────────────────────────────────────────────
$('#hamb')?.addEventListener('click', () => $('#navLinks')?.classList.toggle('open'));
$('#dashMenu')?.addEventListener('click', () => $('#sidebar')?.classList.toggle('open'));
$$('.nav nav a, .nav nav button').forEach(el => el.addEventListener('click', () => $('#navLinks')?.classList.remove('open')));
$$('.sidebar a:not(.brand)').forEach(link => link.addEventListener('click', () => {
  $$('.sidebar a:not(.brand)').forEach(el => el.classList.toggle('active', el === link));
  $('#sidebar')?.classList.remove('open');
}));

// ─── EmailJS ──────────────────────────────────────────────────────────────────
const EMAILJS_SERVICE          = 'service_xfigj0j';
const EMAILJS_TEMPLATE         = 'template_66qr99n';
const EMAILJS_TEMPLATE_WELCOME  = 'template_66qr99n';
const EMAILJS_SERVICE_NEW      = 'service_f1177fg';
const EMAILJS_TEMPLATE_RECOVERY = 'template_wmpoea7';
const EMAILJS_PUBLIC_OLD = 'zP279ErAvtQqvuGTO';
const EMAILJS_PUBLIC     = '7sBJtPMH64eNQ9sbU';

let _verifyCode = null, _verifyEmail = null;
function generateCode() { return String(Math.floor(100000 + Math.random() * 900000)); }

async function sendVerificationEmail(toEmail, toName, code) {
  try {
    if (typeof emailjs === 'undefined') throw new Error('EmailJS não carregado');
    emailjs.init(EMAILJS_PUBLIC_OLD);
    await emailjs.send(EMAILJS_SERVICE, EMAILJS_TEMPLATE, { to_email:toEmail, to_name:toName||'Aluno', code, reply_to:'lumierecodeverify@gmail.com' });
    return { ok:true };
  } catch(e) { console.warn('[EmailJS]', e.message||e); return { ok:false, err:e }; }
}
async function sendWelcomeEmail(toEmail, toName, accessKey) {
  try {
    if (typeof emailjs === 'undefined') throw new Error('EmailJS não carregado');
    emailjs.init(EMAILJS_PUBLIC_OLD);
    await emailjs.send(EMAILJS_SERVICE, EMAILJS_TEMPLATE_WELCOME, { to_email:toEmail, to_name:toName||'Aluno', access_key:accessKey, reply_to:'lumierecodeverify@gmail.com' });
    return { ok:true };
  } catch(e) { console.warn('[EmailJS] Welcome', e.message||e); return { ok:false, err:e }; }
}
async function sendRecoveryEmail(toEmail, toName, code) {
  try {
    if (typeof emailjs === 'undefined') throw new Error('EmailJS não carregado');
    emailjs.init(EMAILJS_PUBLIC);
    await emailjs.send(EMAILJS_SERVICE_NEW, EMAILJS_TEMPLATE_RECOVERY, { to_email:toEmail, to_name:toName||'Aluno', code, reply_to:'lumierecodeverify@gmail.com' });
    return { ok:true };
  } catch(e) { console.warn('[EmailJS] Recovery', e.message||e); return { ok:false, err:e }; }
}

$('#sendCodeBtn')?.addEventListener('click', async () => {
  const name = $('#regName')?.value.trim(), email = $('#regEmail')?.value.trim();
  const pass = $('#regPass')?.value, key = ($('#regKey')?.value||'').trim().toUpperCase();
  if (!name||!email||!pass||!key) { $('#authMsg').textContent='Preencha todos os campos antes de continuar.'; return; }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { $('#authMsg').textContent='Email inválido.'; return; }
  if (pass.length < 6) { $('#authMsg').textContent='Senha muito curta. Mínimo 6 caracteres.'; return; }
  if (!isValidKeyFormat(key)) { $('#authMsg').textContent='Chave inválida. Gere uma key pelo painel de planos.'; return; }
  const btn = $('#sendCodeBtn'); btn.textContent='Enviando...'; btn.disabled=true; $('#authMsg').textContent='';
  _verifyCode = generateCode(); _verifyEmail = email;
  const res = await sendVerificationEmail(email, name, _verifyCode);
  $('#regStep1').classList.add('hidden'); $('#regStep2').classList.remove('hidden'); $('#codeEmailLabel').textContent = email;
  if (res.ok) { $('#authMsg').textContent='✅ Código enviado! Verifique seu email (incluindo spam).'; }
  else { $('#authMsg').textContent=`⚠️ Email não configurado. Código de teste: ${_verifyCode}`; console.info('[DEV] Código:', _verifyCode); }
  btn.textContent='Enviar código de verificação'; btn.disabled=false; startResendCooldown();
});

let _resendCooldown = null;
function startResendCooldown() {
  const btn = $('#resendCodeBtn'); if (!btn) return;
  let s = 30; btn.disabled=true; btn.textContent=`Reenviar código (${s}s)`;
  clearInterval(_resendCooldown);
  _resendCooldown = setInterval(() => {
    s--;
    if (s <= 0) { clearInterval(_resendCooldown); btn.disabled=false; btn.textContent='Reenviar código'; }
    else btn.textContent=`Reenviar código (${s}s)`;
  }, 1000);
}
$('#resendCodeBtn')?.addEventListener('click', async () => {
  if (!_verifyEmail) return;
  _verifyCode = generateCode(); $('#authMsg').textContent='Reenviando...';
  const res = await sendVerificationEmail(_verifyEmail, $('#regName')?.value.trim()||'Aluno', _verifyCode);
  $('#authMsg').textContent = res.ok ? '✅ Novo código enviado!' : `⚠️ Código de teste: ${_verifyCode}`;
  if (!res.ok) console.info('[DEV]', _verifyCode);
  startResendCooldown();
});

$('#registerBtn')?.addEventListener('click', async () => {
  const code = ($('#regCode')?.value||'').trim();
  if (!_verifyCode||!_verifyEmail) { $('#authMsg').textContent='Solicite o código primeiro.'; return; }
  if (code !== _verifyCode) { $('#authMsg').textContent='❌ Código incorreto. Verifique e tente novamente.'; return; }
  $('#authMsg').textContent='Criando conta...';
  const name = $('#regName').value.trim(), key = ($('#regKey').value||'').trim().toUpperCase();
  const result = await activateAccount({ name, email:_verifyEmail, password:$('#regPass').value, key });
  if (!result.ok) { $('#authMsg').textContent=result.msg; return; }
  $('#authMsg').textContent='Enviando suas chaves por email...';
  const wRes = await sendWelcomeEmail(_verifyEmail, name, key);
  if (!wRes.ok) { console.info('[DEV] Key:', key); $('#authMsg').textContent=`⚠️ Email não configurado. Guarde sua key: ${key}`; setTimeout(() => { location.href='dashboard.html'; }, 3000); return; }
  location.href='dashboard.html';
});

$$('.tab').forEach(tab => tab.addEventListener('click', () => {
  $$('.tab').forEach(el => el.classList.remove('active')); tab.classList.add('active');
  const t = tab.dataset.tab;
  $('#registerBox')?.classList.toggle('hidden', t!=='register');
  $('#loginBox')?.classList.toggle('hidden', t!=='login');
  $('#recoveryBox')?.classList.toggle('hidden', t!=='recovery');
  if ($('#authMsg')) $('#authMsg').textContent='';
}));
$('#openRecoveryBtn')?.addEventListener('click', () => {
  $$('.tab').forEach(el => el.classList.toggle('active', el.dataset.tab==='recovery'));
  $('#loginBox')?.classList.add('hidden'); $('#registerBox')?.classList.add('hidden'); $('#recoveryBox')?.classList.remove('hidden');
  if ($('#authMsg')) $('#authMsg').textContent='';
});

let _recEmail=null, _recCode=null;
$('#recVerifyBtn')?.addEventListener('click', async () => {
  const email=($('#recEmail')?.value||'').trim().toLowerCase(), accKey=($('#recRecoveryKey')?.value||'').trim().toUpperCase();
  if (!email||!accKey) { $('#authMsg').textContent='Preencha o email e sua chave de acesso.'; return; }
  const acc=accounts().find(a=>normalizedEmail(a.email)===email);
  if (!acc) { $('#authMsg').textContent='❌ Email não encontrado.'; return; }
  if (!acc.key||acc.key!==accKey) { $('#authMsg').textContent='❌ Chave de acesso não corresponde a esse email.'; return; }
  _recEmail=email; _recCode=generateCode(); $('#authMsg').textContent='Enviando código de recuperação...';
  const res=await sendRecoveryEmail(email, acc.name||'Aluno', _recCode);
  if (res.ok) { $('#authMsg').textContent='✅ Código enviado! Verifique seu email.'; }
  else { console.info('[DEV] Código de recuperação:', _recCode); $('#authMsg').textContent=`⚠️ Email não configurado. Código de teste: ${_recCode}`; }
  $('#recStep1').classList.add('hidden'); $('#recStep2').classList.remove('hidden');
});
$('#recSaveBtn')?.addEventListener('click', async () => {
  const code=($('#recCode2')?.value||'').trim(), np=$('#recNewPass')?.value||'', conf=$('#recConfirmPass')?.value||'';
  if (!_recCode||code!==_recCode) { $('#authMsg').textContent='❌ Código incorreto.'; return; }
  if (np.length<6) { $('#authMsg').textContent='Senha muito curta. Mínimo 6 caracteres.'; return; }
  if (np!==conf) { $('#authMsg').textContent='❌ As senhas não coincidem.'; return; }
  const list=accounts(); const idx=list.findIndex(a=>normalizedEmail(a.email)===_recEmail);
  if (idx<0) { $('#authMsg').textContent='Conta não encontrada.'; return; }
  list[idx].passHash=await hashPassword(np); list[idx].sessionToken=generateSessionToken(); setAccounts(list); _recCode=null;
  $('#authMsg').textContent='✅ Senha atualizada! Faça login com sua nova senha.';
  setTimeout(() => {
    $$('.tab').forEach(el=>el.classList.toggle('active', el.dataset.tab==='login'));
    $('#recoveryBox')?.classList.add('hidden'); $('#recStep1').classList.remove('hidden'); $('#recStep2').classList.add('hidden');
    $('#loginBox')?.classList.remove('hidden');
    if ($('#logEmail')) $('#logEmail').value=_recEmail||''; $('#authMsg').textContent='';
  }, 2000);
});
$('#loginBtn')?.addEventListener('click', async () => {
  $('#authMsg').textContent='Entrando...';
  const result=await login($('#logEmail').value.trim(), $('#logPass').value);
  if (!result.ok) { $('#authMsg').textContent=result.msg; return; }
  location.href=result.redirect||'dashboard.html';
});

// ─── Guard do dashboard ───────────────────────────────────────────────────────
function guardDashboard() {
  if (!location.pathname.includes('dashboard')) return null;
  const user=readJson('lm_user', {});
  if (!user.active||!isValidKeyFormat(user.key)) { location.href='index.html'; return null; }
  const list=accounts(); const acc=list.find(a=>normalizedEmail(a.email)===normalizedEmail(user.email));
  if (!acc) { localStorage.removeItem('lm_user'); location.href='index.html'; return null; }
  if (acc.sessionToken&&user.sessionToken&&acc.sessionToken!==user.sessionToken) {
    localStorage.removeItem('lm_user'); alert('Sua sessão foi encerrada porque você entrou em outro dispositivo.'); location.href='index.html'; return null;
  }
  if (!user.permanent&&user.expiresAt&&new Date(user.expiresAt)<new Date()) { localStorage.removeItem('lm_user'); location.href='index.html'; return null; }
  return user;
}

function formatAccessInfo(access) {
  if (!access) return '';
  return access.permanent ? `${access.plan} - acesso vitalício` : `${access.plan} - ${access.days} dias`;
}

// ─── Liberação por dia ────────────────────────────────────────────────────────
function getDaysSinceActivation(user) {
  if (!user || !user.activatedAt) return 0;
  const activated = new Date(user.activatedAt);
  const now = new Date();
  // Zera horas pra contar dias inteiros (dia 1 = mesmo dia da ativação)
  const msPerDay = 86400000;
  const diff = Math.floor((now - activated) / msPerDay);
  return Math.max(0, diff);
}

// Quantos módulos estão desbloqueados agora
// Dia 0 (mesmo dia): 1 módulo | Dia 1: 2 | Dia 2: 3 ... até o total
function getUnlockedCount(user, totalModules) {
  const days = getDaysSinceActivation(user);
  return Math.min(days + 1, totalModules); // +1 porque dia 0 já libera o primeiro
}

// Retorna em quantos dias o módulo de índice `idx` será liberado
function daysUntilUnlock(idx, user) {
  const days = getDaysSinceActivation(user);
  return Math.max(0, idx - days);
}

// ─── Labels ───────────────────────────────────────────────────────────────────
const biotypeLabel  = v => ({ ecto:'Ectomorfo', meso:'Mesomorfo', endo:'Endomorfo', naosei:'A definir' }[v]||'A definir');
const genderLabel   = v => ({ male:'Homem', female:'Mulher' }[v]||'Perfil');
const styleFocusLabel = v => ({ pele:'Aparência e cuidado', roupa:'Estilo e caimento', postura:'Postura e confiança', fisico:'Físico e rotina' }[v]||'Visual geral');
const bodyTypeLabel   = v => ({ magro:'Magro', medio:'Médio', acima:'Acima do peso' }[v]||'Não informado');
const experienceLabel = v => ({ iniciante:'Iniciante', intermediario:'Intermediário', avancado:'Avançado' }[v]||'Não informado');
const sleepLabel  = v => ({ baixo:'Menos de 6h', medio:'6h a 7h', bom:'8h ou mais' }[v]||'Não informado');
const timeLabel   = v => ({ 15:'15 min/dia', 30:'30 min/dia', 45:'45+ min/dia' }[v]||'Não informado');
const goalLabel   = v => ({ massa:'Ganhar massa', definicao:'Definir', emagrecer:'Emagrecer com saúde', estilo:'Melhorar aparência' }[v]||'Evoluir aparência');

// ═════════════════════════════════════════════════════════════════════════════
// ── CONTEÚDO DOS MÓDULOS DO CURSO ──────────────────────────────────────────
// ═════════════════════════════════════════════════════════════════════════════

function buildModuleContent(id, gender) {
  const isMale = gender === 'male';

  const modules = {
    // ── Módulo 1: Boas-vindas ───────────────────────────────────────────────
    m_welcome: {
      eyebrow: 'Módulo 1', title: 'Comece por aqui',
      intro: 'Bem-vindo ao seu plano de cuidado. Este curso foi criado para ajudar você a melhorar sua aparência de forma saudável, prática e constante. A ideia não é transformar você em outra pessoa — é organizar hábitos que melhoram sua pele, postura, sono, nutrição, grooming, estilo e presença.',
      body: `
        <div class="safe-box"><p><strong>⚕️ Aviso importante:</strong> Este conteúdo não substitui médico, dermatologista, nutricionista, dentista, psicólogo ou qualquer profissional de saúde. Não use hormônios, medicamentos, dietas extremas ou procedimentos sem acompanhamento profissional.</p></div>
        <div class="module-section">
          <h3>O que você vai aprender</h3>
          <p>Aparência não depende de um único fator. Ela é resultado de várias pequenas escolhas repetidas todos os dias: dormir melhor, cuidar da pele, se alimentar melhor, manter o cabelo arrumado, corrigir a postura, beber água e se apresentar com mais confiança.</p>
          <p>Uma rotina simples feita todos os dias vale mais do que uma rotina perfeita feita uma vez.</p>
        </div>
        <div class="module-section">
          <h3>✅ Checklist inicial</h3>
          <div class="checklist-module" id="checklist-welcome">
            ${['Entender meu objetivo principal','Montar uma rotina simples','Começar com poucos hábitos','Evitar exageros','Acompanhar meu progresso','Repetir o básico todos os dias'].map(item=>`<label><input type="checkbox" data-mod-check="welcome" data-item="${item}"><span>${item}</span></label>`).join('')}
          </div>
        </div>
        <div class="task-box"><div class="task-title">📌 Tarefa de hoje</div><p>Escolha um hábito simples para começar amanhã e escreva no campo de dificuldade do seu perfil.</p></div>
      `
    },

    // ── Módulo 2: Fundamentos ───────────────────────────────────────────────
    m_fundamentals: {
      eyebrow: 'Módulo 2', title: 'Fundamentos do Autocuidado',
      intro: 'Looksmaxing saudável significa melhorar sua apresentação pessoal por meio de hábitos reais e sustentáveis. Não é sobre obsessão, comparação ou tentar virar outra pessoa. É sobre melhorar o que já existe em você através de cuidado, disciplina e conhecimento.',
      body: `
        <div class="module-section">
          <h3>Os pilares principais</h3>
          <div class="pillars-grid">
            ${['Pele','Sono','Nutrição','Postura','Cabelo','Estilo','Higiene','Saúde bucal','Expressão','Confiança'].map(p=>`<div class="pillar-item">${p}</div>`).join('')}
          </div>
        </div>
        ${isMale ? `
        <div class="module-section">
          <h3>Foco masculino</h3>
          <p>Para homens, a otimização da aparência geralmente envolve aparência limpa, presença firme e grooming bem feito.</p>
          <ul>
            <li>Pele limpa e bem cuidada</li><li>Controle de oleosidade</li><li>Cabelo alinhado com o formato do rosto</li>
            <li>Barba bem feita ou rosto bem barbeado</li><li>Postura ereta e ombros relaxados</li>
            <li>Roupas com bom caimento</li><li>Sono e treino consistentes</li>
          </ul>
          <div class="safe-box"><p>Definição facial depende de genética, saúde, percentual de gordura, postura, iluminação e cuidados gerais. Não existem promessas de mudança óssea ou resultados milagrosos.</p></div>
        </div>` : `
        <div class="module-section">
          <h3>Foco feminino</h3>
          <p>Para mulheres, a otimização da aparência geralmente envolve pele luminosa, cabelo saudável, postura elegante e autocuidado consistente.</p>
          <ul>
            <li>Limpeza de pele e hidratação</li><li>Proteção solar diária</li><li>Desmaquiagem correta</li>
            <li>Cuidado com cabelo</li><li>Sobrancelhas alinhadas</li>
            <li>Maquiagem como realce, não obrigação</li><li>Postura cervical e expressão relaxada</li>
          </ul>
          <div class="safe-box"><p>O foco é valorizar os traços naturais, não criar pressão estética. Cada pessoa tem traços próprios, e o objetivo é valorizá-los.</p></div>
        </div>`}
        <div class="module-section">
          <h3>✅ Escolha 3 pontos para melhorar primeiro</h3>
          <div class="checklist-module">
            ${['Pele','Sono','Postura','Cabelo','Alimentação','Estilo','Hidratação','Grooming / Maquiagem','Saúde bucal'].map(item=>`<label><input type="checkbox" data-mod-check="fundamentals" data-item="${item}"><span>${item}</span></label>`).join('')}
          </div>
        </div>
      `
    },

    // ── Módulo 3: Rosto (masculino) ─────────────────────────────────────────
    m_skin_male: {
      eyebrow: 'Módulo 3 — Masculino', title: 'Rotina de Rosto para Homens',
      intro: 'A pele masculina tende à oleosidade em muitas pessoas, além de sofrer com barba, suor, treino e exposição ao sol. O objetivo é criar uma rotina simples, rápida e eficiente.',
      body: `
        <div class="safe-box"><p><strong>⚕️ Aviso:</strong> Este conteúdo é educativo. Para acne persistente, rosácea ou condições de pele, procure um dermatologista.</p></div>
        <div class="module-section">
          <h3>☀️ Rotina da manhã</h3>
          <ol class="steps-list">
            <li>Lavar o rosto com água fria ou morna</li><li>Usar sabonete facial adequado ao tipo de pele</li>
            <li>Aplicar hidratante leve</li><li>Usar protetor solar — todos os dias, sem exceção</li>
            <li>Manter barba ou rosto bem limpo</li>
          </ol>
        </div>
        <div class="module-section">
          <h3>Tipos de pele</h3>
          <p><strong>Oleosa:</strong> Sabonete em gel, hidratante oil-free e protetor solar toque seco.</p>
          <p><strong>Seca:</strong> Sabonete suave, hidratante mais nutritivo. Evite lavar o rosto muitas vezes.</p>
          <p><strong>Sensível:</strong> Produtos sem perfume, evite esfoliação agressiva, observe irritações.</p>
          <p><strong>Acneica:</strong> Não espreme espinhas. Troque fronha com frequência, limpe rosto após treino. Procure dermatologista se acne for constante.</p>
        </div>
        <div class="module-section">
          <h3>🌙 Rotina da noite</h3>
          <ol class="steps-list">
            <li>Lavar o rosto</li><li>Remover sujeira, suor e oleosidade acumulada</li>
            <li>Aplicar hidratante</li><li>Usar produtos específicos apenas se a pele tolerar</li>
          </ol>
        </div>
        <div class="module-section">
          <h3>🪒 Cuidados com barba</h3>
          <ul><li>Lavar a barba corretamente</li><li>Aparar o excesso regularmente</li><li>Definir linhas com naturalidade</li><li>Hidratar a região</li><li>Evitar lâmina suja ou barbear com pressa se a pele irrita</li></ul>
        </div>
        <div class="task-box"><div class="task-title">📌 Tarefa: 7 dias de rotina</div>
          <div class="checklist-module">
            ${['Lavar rosto pela manhã','Usar hidratante','Usar protetor solar','Lavar rosto à noite','Manter barba/cabelo alinhados'].map(i=>`<label><input type="checkbox" data-mod-check="skin_male" data-item="${i}"><span>${i}</span></label>`).join('')}
          </div>
        </div>
      `
    },

    // ── Módulo 3: Rosto (feminino) ──────────────────────────────────────────
    m_skin_female: {
      eyebrow: 'Módulo 3 — Feminino', title: 'Rotina de Rosto para Mulheres',
      intro: 'A rotina feminina de pele deve priorizar limpeza, hidratação, proteção solar e remoção correta de maquiagem. O objetivo é manter a barreira da pele saudável, evitar irritação e construir luminosidade de forma gradual.',
      body: `
        <div class="safe-box"><p><strong>⚕️ Aviso:</strong> Este conteúdo é educativo. Para acne, rosácea ou condições específicas de pele, procure um dermatologista.</p></div>
        <div class="module-section">
          <h3>☀️ Rotina da manhã</h3>
          <ol class="steps-list">
            <li>Limpeza suave</li><li>Vitamina C (se a pele tolerar)</li>
            <li>Hidratante</li><li>Protetor solar — todos os dias</li>
            <li>Maquiagem opcional, se quiser</li>
          </ol>
        </div>
        <div class="module-section">
          <h3>🌙 Rotina da noite</h3>
          <ol class="steps-list">
            <li>Remover maquiagem com água micelar, cleansing oil ou balm</li>
            <li>Segunda limpeza com sabonete facial suave (double cleansing)</li>
            <li>Aplicar hidratante</li><li>Usar ativos com cuidado, sem misturar muitos produtos</li>
            <li>Dormir com a pele limpa</li>
          </ol>
        </div>
        <div class="module-section">
          <h3>Double Cleansing</h3>
          <p>Limpeza em duas etapas: a primeira remove maquiagem, protetor solar e oleosidade. A segunda limpa a pele com sabonete suave. Ideal para quem usa maquiagem ou protetor resistente — mas não precisa ser agressiva.</p>
        </div>
        <div class="module-section">
          <h3>⚠️ Cuidados importantes</h3>
          <ul><li>Não dormir maquiada</li><li>Não esfregar o rosto com força</li><li>Não usar muitos ativos ao mesmo tempo</li><li>Trocar fronha com frequência</li><li>Higienizar pincéis de maquiagem</li><li>Não copiar rotina de outra pessoa sem entender sua pele</li></ul>
        </div>
        <div class="task-box"><div class="task-title">📌 Tarefa: 7 dias de rotina</div>
          <div class="checklist-module">
            ${['Limpeza pela manhã','Hidratação','Protetor solar','Remoção de maquiagem à noite','Hidratação antes de dormir'].map(i=>`<label><input type="checkbox" data-mod-check="skin_female" data-item="${i}"><span>${i}</span></label>`).join('')}
          </div>
        </div>
      `
    },

    // ── Módulo 4: Crioterapia ───────────────────────────────────────────────
    m_cryo: {
      eyebrow: 'Módulo 4', title: 'Crioterapia Facial',
      intro: 'A crioterapia facial é o uso controlado do frio no rosto para ajudar na sensação de inchaço, cansaço e vermelhidão temporária. O frio pode melhorar temporariamente a aparência de rosto inchado e trazer sensação de refrescância.',
      body: `
        <div class="safe-box"><p><strong>⚠️ Atenção:</strong> Não aplique gelo direto na pele por muito tempo. O uso incorreto pode causar irritação, vermelhidão, queimadura por frio ou piorar sensibilidades.</p></div>
        <div class="module-section">
          <h3>Como fazer com segurança</h3>
          <ol class="steps-list">
            <li>Envolver o gelo em um pano limpo</li><li>Passar suavemente no rosto</li>
            <li>Não pressionar com força</li><li>Não ficar muito tempo na mesma região</li>
            <li>Usar por poucos minutos</li><li>Hidratar a pele depois</li><li>Usar protetor solar durante o dia</li>
          </ol>
        </div>
        <div class="module-section">
          <h3>Frequência recomendada</h3>
          <p>2 a 4 vezes por semana, ou em dias de maior inchaço. Não precisa fazer várias vezes ao dia.</p>
        </div>
        <div class="module-section">
          <h3>❌ Contraindicações</h3>
          <p>Evitar em caso de: rosácea intensa, feridas, queimaduras, sensibilidade ao frio, dor, alergia ou pele muito irritada.</p>
        </div>
        ${isMale ? `<div class="module-section"><h3>Para homens</h3><p>Pode ser usado em manhãs de rosto inchado, depois de noite ruim de sono ou antes de um evento. Combine com higiene facial, hidratação, barba alinhada e protetor solar.</p></div>` : `<div class="module-section"><h3>Para mulheres</h3><p>Também podem ser usados ice globes ou gua sha frio, sempre com movimentos leves. O objetivo é relaxar e reduzir aparência de inchaço — não forçar ou "raspar" o rosto.</p></div>`}
        <div class="task-box"><div class="task-title">📌 Tarefa</div><p>Testar a técnica no máximo 2 vezes na primeira semana e observar como a pele reage.</p></div>
      `
    },

    // ── Módulo 5: Cabelo/Grooming (masculino) ───────────────────────────────
    m_hair_male: {
      eyebrow: 'Módulo 5 — Masculino', title: 'Cabelo, Barba e Presença',
      intro: 'Cabelo e barba mudam muito a percepção do rosto. Um corte bem escolhido pode valorizar o formato facial, deixar a aparência mais limpa e transmitir mais cuidado.',
      body: `
        <div class="module-section">
          <h3>Cabelo</h3>
          <ul><li>Escolher corte de acordo com formato do rosto</li><li>Manter manutenção frequente</li><li>Evitar cabelo oleoso ou sem forma</li><li>Usar produtos com moderação — não exagerar em gel ou pomada</li><li>Lavar conforme necessidade do couro cabeludo</li></ul>
        </div>
        <div class="module-section">
          <h3>Barba</h3>
          <ul><li>Barba cheia precisa estar limpa e aparada</li><li>Barba falhada funciona melhor curta</li><li>Rosto sem barba precisa estar bem barbeado</li><li>Linhas muito artificiais podem pesar o visual</li><li>Hidratar a região ajuda a evitar irritação</li></ul>
        </div>
        <div class="module-section">
          <h3>Presença masculina</h3>
          <p>A presença masculina não depende de tentar parecer agressivo. Ela vem de postura, calma, higiene, roupa bem ajustada e segurança.</p>
          <ul><li>Ombros abertos sem tensão</li><li>Queixo neutro</li><li>Olhar relaxado</li><li>Falar com calma</li><li>Andar sem pressa exagerada</li><li>Usar roupas limpas e com bom caimento</li></ul>
        </div>
        <div class="task-box"><div class="task-title">📌 Escolha uma melhoria de grooming para esta semana</div>
          <div class="checklist-module">
            ${['Cortar cabelo','Aparar barba','Organizar sobrancelha','Ajustar perfume','Melhorar higiene bucal','Separar roupas melhores para sair'].map(i=>`<label><input type="checkbox" data-mod-check="hair_male" data-item="${i}"><span>${i}</span></label>`).join('')}
          </div>
        </div>
      `
    },

    // ── Módulo 5: Cabelo/Maquiagem (feminino) ───────────────────────────────
    m_hair_female: {
      eyebrow: 'Módulo 5 — Feminino', title: 'Cabelo, Maquiagem e Presença',
      intro: 'Cabelo, maquiagem e postura são ferramentas de expressão. O objetivo não é criar obrigação, mas ajudar a valorizar os traços naturais e deixar você mais confiante.',
      body: `
        <div class="module-section">
          <h3>Cabelo</h3>
          <ul><li>Manter cabelo limpo e bem cuidado</li><li>Escolher finalização compatível com o tipo de fio</li><li>Evitar excesso de calor sem proteção</li><li>Cuidar das pontas</li><li>Usar penteados que valorizem o rosto</li><li>Fazer hidratação conforme necessidade</li></ul>
        </div>
        <div class="module-section">
          <h3>Maquiagem</h3>
          <p>A maquiagem deve ser tratada como realce, não como necessidade. O foco é valorizar a pele e expressão.</p>
          <ul><li>Preparar a pele antes de aplicar</li><li>Usar produtos compatíveis com o tom da pele</li><li>Remover maquiagem à noite, sempre</li><li>Higienizar pincéis regularmente</li><li>Não usar maquiagem vencida</li></ul>
        </div>
        <div class="module-section">
          <h3>Sobrancelhas</h3>
          <p>Sobrancelhas influenciam muito a expressão facial. O ideal é manter um formato limpo, sem exagerar na retirada.</p>
        </div>
        <div class="module-section">
          <h3>Presença feminina</h3>
          <ul><li>Coluna alongada</li><li>Queixo neutro</li><li>Expressão relaxada</li><li>Movimentos leves</li><li>Respiração calma</li><li>Roupa com bom caimento</li><li>Cabelo organizado</li></ul>
        </div>
        <div class="task-box"><div class="task-title">📌 Escolha uma melhoria para esta semana</div>
          <div class="checklist-module">
            ${['Organizar cabelo','Limpar pincéis','Ajustar sobrancelha','Montar rotina de desmaquiagem','Separar looks que valorizem seu estilo','Melhorar postura no espelho'].map(i=>`<label><input type="checkbox" data-mod-check="hair_female" data-item="${i}"><span>${i}</span></label>`).join('')}
          </div>
        </div>
      `
    },

    // ── Módulo 6: Nutrição ──────────────────────────────────────────────────
    m_nutrition: {
      eyebrow: 'Módulo 6', title: 'Nutrição para Pele, Cabelo e Aparência',
      intro: 'A aparência também reflete hábitos internos. Pele, cabelo, energia, recuperação e disposição são influenciados por alimentação, hidratação, sono e rotina. O objetivo não é fazer dieta extrema — é manter uma alimentação equilibrada, suficiente e sustentável.',
      body: `
        <div class="safe-box"><p><strong>⚕️ Aviso:</strong> Este conteúdo é educativo. Para dietas, suplementação e condições de saúde específicas, consulte um nutricionista ou médico.</p></div>
        <div class="module-section">
          <h3>Base alimentar</h3>
          <ul><li>Beber água ao longo do dia</li><li>Comer frutas, verduras e legumes</li><li>Consumir proteína suficiente</li><li>Incluir boas fontes de gordura</li><li>Evitar excesso de ultraprocessados e açúcar</li><li>Manter regularidade nas refeições</li></ul>
        </div>
        <div class="module-section">
          <h3>Nutrientes importantes para a pele e cabelo</h3>
          <p><strong>Vitamina A:</strong> Relacionada à pele e renovação celular.</p>
          <p><strong>Vitamina C:</strong> Importante para colágeno e defesa antioxidante.</p>
          <p><strong>Vitamina E:</strong> Ajuda na proteção celular.</p>
          <p><strong>Zinco:</strong> Participa de processos ligados à pele, imunidade e recuperação.</p>
          <p><strong>Ômega-3:</strong> Pode ajudar em processos inflamatórios e saúde geral.</p>
          <p><strong>Colágeno:</strong> Pode fazer sentido, mas não é milagre. O resultado depende de proteína total, vitamina C, treino, sono e consistência.</p>
        </div>
        ${isMale ? `<div class="module-section"><h3>Foco masculino</h3><ul><li>Proteína suficiente para recuperação</li><li>Treino com segurança</li><li>Sono adequado</li><li>Hidratação constante</li><li>Evitar álcool em excesso</li><li>Não usar hormônios sem acompanhamento médico</li></ul></div>` : `<div class="module-section"><h3>Foco feminino</h3><ul><li>Comer o suficiente — evitar restrição excessiva</li><li>Observar ferro e vitamina D com profissional</li><li>Manter proteína adequada</li><li>Hidratação constante</li><li>Evitar dietas muito restritivas</li><li>Respeitar o corpo e o ciclo</li></ul></div>`}
        <div class="task-box"><div class="task-title">📌 Tarefa: Monte um prato base por dia</div>
          <div class="checklist-module">
            ${['Uma fonte de proteína','Um carboidrato','Verduras ou legumes','Água durante a refeição','Uma fruta no dia'].map(i=>`<label><input type="checkbox" data-mod-check="nutrition" data-item="${i}"><span>${i}</span></label>`).join('')}
          </div>
        </div>
      `
    },

    // ── Módulo 7: Sono ──────────────────────────────────────────────────────
    m_sleep: {
      eyebrow: 'Módulo 7', title: 'Sono e Aparência',
      intro: 'Sono é um dos pilares mais importantes da aparência. Dormir mal pode aumentar a aparência de cansaço, piorar recuperação, alterar fome, aumentar estresse e afetar a pele.',
      body: `
        <div class="module-section">
          <h3>Por que o sono importa para o visual</h3>
          <ul><li>Recuperação da pele durante a noite</li><li>Mais energia e humor</li><li>Controle de estresse</li><li>Aparência descansada</li><li>Recuperação muscular</li><li>Menos inchaço visual</li></ul>
        </div>
        <div class="module-section">
          <h3>🌙 2 horas antes de dormir</h3>
          <ul><li>Reduzir telas quando possível</li><li>Evitar luz muito forte</li><li>Evitar refeições muito pesadas</li><li>Organizar o ambiente</li></ul>
        </div>
        <div class="module-section">
          <h3>1 hora antes de dormir</h3>
          <ul><li>Banho</li><li>Skincare noturno</li><li>Separar roupa do dia seguinte</li><li>Reduzir estímulos</li><li>Deixar o quarto mais escuro</li></ul>
        </div>
        <div class="module-section">
          <h3>☀️ Ao acordar</h3>
          <ul><li>Beber água</li><li>Pegar luz natural</li><li>Fazer movimento leve</li><li>Evitar celular imediatamente (se possível)</li></ul>
        </div>
        ${isMale ? `<div class="module-section"><h3>Dica masculina</h3><p>Observe sua posição de dormir para evitar acordar com marcas no mesmo lado do rosto. Priorize sono para recuperação física e treino.</p></div>` : `<div class="module-section"><h3>Dica feminina</h3><p>Uma fronha de seda ou touca de cetim pode reduzir atrito no cabelo. Sleeping mask também pode ajudar se o quarto tiver muita luz.</p></div>`}
        <div class="task-box"><div class="task-title">📌 Tarefa: 7 dias de sono melhor</div>
          <div class="checklist-module">
            ${['Dormir e acordar em horários parecidos','Reduzir tela antes de dormir','Fazer skincare noturno','Beber água ao acordar'].map(i=>`<label><input type="checkbox" data-mod-check="sleep" data-item="${i}"><span>${i}</span></label>`).join('')}
          </div>
        </div>
      `
    },

    // ── Módulo 8: Postura ───────────────────────────────────────────────────
    m_posture: {
      eyebrow: 'Módulo 8', title: 'Postura e Linguagem Corporal',
      intro: 'Postura muda a forma como você se apresenta. Ela influencia presença, confiança e percepção visual. O objetivo não é fingir ser outra pessoa — é alinhar corpo, respiração e expressão.',
      body: `
        <div class="module-section">
          <h3>Pontos fundamentais</h3>
          <ul><li>Queixo neutro</li><li>Pescoço alinhado</li><li>Ombros relaxados</li><li>Coluna ereta</li><li>Respiração calma</li><li>Evitar cabeça projetada para frente</li><li>Evitar tensão no rosto</li></ul>
        </div>
        ${isMale ? `<div class="module-section"><h3>Presença masculina</h3><ul><li>Ombros abertos sem parecer forçado</li><li>Passos firmes</li><li>Olhar relaxado</li><li>Falar com clareza</li><li>Evitar postura curvada</li><li>Mewing: apenas como postura leve da língua, sem prometer mudança facial</li></ul></div>` : `<div class="module-section"><h3>Elegância feminina</h3><ul><li>Coluna longa</li><li>Pescoço alinhado</li><li>Expressão tranquila</li><li>Movimentos limpos</li><li>Respiração baixa</li><li>Porte elegante sem rigidez</li></ul></div>`}
        <div class="module-section">
          <h3>Exercício diário de 5 minutos</h3>
          <ol class="steps-list">
            <li>Ficar em pé contra a parede</li><li>Encostar parte de trás da cabeça, costas e quadril</li>
            <li>Respirar fundo</li><li>Relaxar ombros</li><li>Manter queixo neutro</li>
            <li>Caminhar lentamente mantendo o alinhamento</li>
          </ol>
        </div>
        <div class="task-box"><div class="task-title">📌 Tarefa</div><p>Fazer o exercício de postura por 5 minutos todos os dias durante uma semana.</p></div>
      `
    },

    // ── Módulo 9: Estilo ────────────────────────────────────────────────────
    m_style: {
      eyebrow: 'Módulo 9', title: 'Estilo, Roupa e Apresentação',
      intro: 'Estilo não significa usar roupa cara. Significa usar roupas limpas, bem cuidadas, com bom caimento e coerentes com sua personalidade.',
      body: `
        <div class="module-section">
          <h3>Pontos principais</h3>
          <ul><li>Roupas limpas e bem cuidadas</li><li>Bom caimento</li><li>Cores que combinam entre si</li><li>Tênis ou sapato limpo</li><li>Perfume na medida</li><li>Unhas cuidadas</li><li>Higiene bucal</li></ul>
        </div>
        ${isMale ? `<div class="module-section"><h3>Para homens</h3><ul><li>Camisetas com bom caimento</li><li>Calças que não fiquem largas demais</li><li>Tênis limpo</li><li>Barba/cabelo em harmonia com a roupa</li><li>Perfume sem exagero</li><li>Peças básicas de qualidade</li></ul></div>` : `<div class="module-section"><h3>Para mulheres</h3><ul><li>Roupas que valorizem o estilo pessoal</li><li>Cabelo e acessórios em harmonia</li><li>Maquiagem opcional e equilibrada</li><li>Sapatos limpos</li><li>Acessórios sem excesso visual</li><li>Peças que tragam conforto e confiança</li></ul></div>`}
        <div class="task-box"><div class="task-title">📌 Monte 3 combinações de roupa</div>
          <div class="checklist-module">
            ${['Para o dia a dia','Para sair','Para ocasião mais arrumada'].map(i=>`<label><input type="checkbox" data-mod-check="style" data-item="${i}"><span>${i}</span></label>`).join('')}
          </div>
        </div>
      `
    },

    // ── Módulo 10: Higiene ──────────────────────────────────────────────────
    m_hygiene: {
      eyebrow: 'Módulo 10', title: 'Higiene, Saúde Bucal e Detalhes',
      intro: 'Pequenos detalhes mudam muito a percepção de cuidado. Higiene e saúde bucal são pilares básicos de aparência.',
      body: `
        <div class="safe-box"><p><strong>⚕️ Aviso:</strong> Para saúde bucal, procure um dentista regularmente. Este conteúdo não substitui acompanhamento profissional.</p></div>
        <div class="module-section">
          <h3>Pontos importantes</h3>
          <ul><li>Escovar os dentes corretamente</li><li>Usar fio dental</li><li>Cuidar do hálito</li><li>Limpar a língua</li><li>Manter unhas limpas e cuidadas</li><li>Cuidar do cheiro corporal</li><li>Lavar roupas regularmente</li></ul>
        </div>
        <div class="module-section">
          <h3>✅ Checklist semanal</h3>
          <div class="checklist-module">
            ${['Trocar fronha','Lavar toalha','Cortar unhas','Organizar cabelo/barba/sobrancelha','Conferir escova de dentes','Limpar tênis','Separar roupas limpas'].map(i=>`<label><input type="checkbox" data-mod-check="hygiene" data-item="${i}"><span>${i}</span></label>`).join('')}
          </div>
        </div>
      `
    },

    // ── Módulo 11: Rotina semanal ───────────────────────────────────────────
    m_weekly: {
      eyebrow: 'Módulo 11', title: 'Rotina Semanal de Evolução',
      intro: 'A evolução vem da repetição. Use este módulo como guia de referência para a sua semana.',
      body: `
        <div class="module-section">
          <h3>☀️ Rotina diária — Manhã</h3>
          <ul><li>Beber água</li><li>Lavar o rosto</li><li>Hidratar</li><li>Usar protetor solar</li><li>Arrumar cabelo</li><li>Conferir postura</li></ul>
        </div>
        <div class="module-section">
          <h3>Durante o dia</h3>
          <ul><li>Comer bem</li><li>Beber água</li><li>Evitar ficar curvado por muito tempo</li><li>Caminhar ou treinar se estiver no plano</li><li>Evitar tocar muito no rosto</li></ul>
        </div>
        <div class="module-section">
          <h3>🌙 Rotina noturna</h3>
          <ul><li>Limpar o rosto</li><li>${isMale?'Manter a barba cuidada':'Remover maquiagem se usar'}</li><li>Hidratar</li><li>Organizar roupa do dia seguinte</li><li>Reduzir tela</li><li>Dormir melhor</li></ul>
        </div>
        <div class="module-section">
          <h3>Revisão semanal</h3>
          <div class="checklist-module">
            ${['Revisar progresso','Trocar fronha','Ajustar cabelo/barba/sobrancelha','Organizar roupas','Planejar treino ou caminhada','Revisar o que funcionou'].map(i=>`<label><input type="checkbox" data-mod-check="weekly_mod" data-item="${i}"><span>${i}</span></label>`).join('')}
          </div>
        </div>
      `
    }
  };
  return modules[id] || { eyebrow:'Módulo', title:'Conteúdo', intro:'', body:'' };
}

// ─── Definição dos módulos por gênero ─────────────────────────────────────────
function getCourseModules(gender) {
  const isMale = gender === 'male';
  const base = [
    { id:'m_welcome',      title:'Comece por aqui',                     desc:'Entenda a proposta do curso e organize seus primeiros hábitos.',      time:'10 min', tag:'essencial',  importance:'Primeiro passo obrigatório' },
    { id:'m_fundamentals', title:'Fundamentos do Autocuidado',           desc:'Os pilares da aparência saudável e como aplicar no dia a dia.',       time:'15 min', tag:'essencial',  importance:'Base do curso' },
    { id:'m_cryo',         title:'Crioterapia Facial',                   desc:'Como usar o frio com segurança para melhorar a aparência.',           time:'8 min',  tag:'opcional',   importance:'Técnica complementar' },
    { id:'m_nutrition',    title:'Nutrição para Pele e Aparência',       desc:'Alimentação equilibrada que apoia pele, cabelo e energia.',           time:'18 min', tag:'essencial',  importance:'Pilar interno' },
    { id:'m_sleep',        title:'Sono e Aparência',                     desc:'Por que dormir bem transforma sua aparência mais do que qualquer produto.', time:'12 min', tag:'essencial', importance:'Pilar de recuperação' },
    { id:'m_posture',      title:`Postura ${isMale?'Masculina':'Feminina'}`, desc:'Corrija o alinhamento corporal e transmita mais presença.',       time:'10 min', tag:'diario',     importance:'Impacto imediato' },
    { id:'m_style',        title:`Estilo ${isMale?'Masculino':'Feminino'}`,  desc:'Roupas, caimento e apresentação no dia a dia.',                  time:'12 min', tag:'diario',     importance:'Apresentação pessoal' },
    { id:'m_hygiene',      title:'Higiene e Saúde Bucal',                desc:'Os detalhes que fazem toda a diferença na percepção de cuidado.',    time:'8 min',  tag:'essencial',  importance:'Base obrigatória' },
    { id:'m_weekly',       title:'Rotina Semanal',                       desc:'Transforme tudo em uma rotina repetível e sustentável.',             time:'10 min', tag:'diario',     importance:'Manutenção contínua' },
  ];
  const genderSpecific = isMale
    ? [{ id:'m_skin_male',   title:'Rotina de Rosto para Homens', desc:'Skincare masculino simples e eficiente para qualquer tipo de pele.',  time:'15 min', tag:'essencial',  importance:'Cuidado diário' },
       { id:'m_hair_male',   title:'Cabelo, Barba e Presença',    desc:'Grooming, alinhamento e presença masculina no dia a dia.',            time:'12 min', tag:'diario',     importance:'Grooming completo' }]
    : [{ id:'m_skin_female', title:'Rotina de Rosto para Mulheres', desc:'Skincare feminino com double cleansing, hidratação e proteção solar.', time:'15 min', tag:'essencial', importance:'Cuidado diário' },
       { id:'m_hair_female', title:'Cabelo, Maquiagem e Presença', desc:'Cuidado do cabelo, maquiagem como realce e postura elegante.',          time:'12 min', tag:'diario',    importance:'Autocuidado completo' }];
  return [...base.slice(0,2), ...genderSpecific, ...base.slice(2)];
}

// ─── Dados do Painel Diário ───────────────────────────────────────────────────
function getDailyTasks(gender) {
  const isMale = gender === 'male';
  const morning = isMale
    ? ['Beber água ao acordar','Lavar o rosto','Usar hidratante','Usar protetor solar','Arrumar o cabelo ou barba','Conferir postura','Evitar tocar o rosto']
    : ['Beber água ao acordar','Lavar o rosto','Usar hidratante','Usar protetor solar','Cuidar do cabelo','Conferir postura','Evitar tocar o rosto'];
  const night = isMale
    ? ['Lavar o rosto à noite','Remover oleosidade e suor','Aplicar hidratante noturno','Organizar roupa do dia seguinte','Reduzir tela antes de dormir','Dormir no horário planejado']
    : ['Remover maquiagem (se usou)','Segunda limpeza do rosto','Aplicar hidratante noturno','Organizar roupa do dia seguinte','Reduzir tela antes de dormir','Dormir no horário planejado'];
  return { morning, night };
}

// ─── Jornada de 14 dias ───────────────────────────────────────────────────────
const JOURNEY_DAYS = [
  { day:1,  title:'Rotina Facial',      desc:'Monte e siga a rotina facial básica pela primeira vez.' },
  { day:2,  title:'Sono',              desc:'Organize seu horário de dormir e acordar. Reduza tela antes de dormir.' },
  { day:3,  title:'Cabelo e Grooming', desc:'Ajuste cabelo, barba, sobrancelha ou maquiagem conforme seu perfil.' },
  { day:4,  title:'Hidratação',        desc:'Beba água ao longo do dia e mantenha alimentação simples.' },
  { day:5,  title:'Postura',           desc:'Pratique o exercício de postura por 5 minutos.' },
  { day:6,  title:'Crioterapia',       desc:'Teste a técnica do gelo com segurança, 1 vez.' },
  { day:7,  title:'Revisão Visual',    desc:'Observe sua expressão e postura no espelho sem se comparar com outros.' },
  { day:8,  title:'Repita a Rotina',   desc:'Repita a rotina facial sem adicionar produtos novos. Consistência é tudo.' },
  { day:9,  title:'Movimento',         desc:'Caminhe ou treine com segurança. Algo simples já é suficiente.' },
  { day:10, title:'Nutrição',          desc:'Prepare uma refeição com proteína, carboidrato e vegetais.' },
  { day:11, title:'Tela Antes de Dormir', desc:'Reduza excesso de tela antes de dormir e observe a qualidade do sono.' },
  { day:12, title:'Guarda-roupa',      desc:'Reveja o caimento das suas peças. Monte uma combinação nova.' },
  { day:13, title:'Grooming Completo', desc:'Reveja cabelo, barba, maquiagem, sobrancelha — o que faz parte da sua rotina.' },
  { day:14, title:'Revisão Final',     desc:'Olhe para onde você chegou. Mantenha o básico funcionando.' },
];

// ─── Storage do curso ─────────────────────────────────────────────────────────
const getCourseDone    = () => readJson('lm_course_done', []);
const setCourseDone    = (v) => writeJson('lm_course_done', v);
const getDailyDone     = () => readJson('lm_daily', {});
const setDailyDone     = (v) => writeJson('lm_daily', v);
const getJourneyDone   = () => readJson('lm_journey', []);
const setJourneyDone   = (v) => writeJson('lm_journey', v);
const getModChecks     = () => readJson('lm_mod_checks', {});
const setModChecks     = (v) => writeJson('lm_mod_checks', v);

// ─── Renderização da área do curso ────────────────────────────────────────────
function renderCourseArea(profile, user) {
  const gender = profile.gender || 'male';
  const isMale = gender === 'male';
  const courseArea = $('#courseArea');
  if (!courseArea) return;

  // Se user não foi passado, tenta ler do storage
  if (!user) user = readJson('lm_user', {});

  // Cabeçalho personalizado
  $('#carePlanTitle').textContent = isMale ? 'Seu Plano Masculino' : 'Seu Plano Feminino';
  $('#carePlanSubtitle').textContent = isMale
    ? 'Seu plano foi montado com foco em pele, presença, postura, grooming, sono, nutrição e evolução diária.'
    : 'Seu plano foi montado com foco em pele, autocuidado, postura, cabelo, sono, nutrição e evolução diária.';

  courseArea.classList.remove('hidden');
  renderTodayCard(gender, user);
  renderCourseModules(gender, user);
  renderDailyPanel(gender);
  renderJourney();
  updateCourseProgress(gender, user);
}

function tagClass(tag) {
  return { essencial:'tag-essencial', diario:'tag-diario', avancado:'tag-avancado', opcional:'tag-opcional' }[tag] || 'tag-essencial';
}
function tagLabel(tag) {
  return { essencial:'Essencial', diario:'Diário', avancado:'Avançado', opcional:'Opcional' }[tag] || tag;
}

let activeModuleId = null;

function renderTodayCard(gender, user) {
  const modules = getCourseModules(gender);
  const unlockedCount = getUnlockedCount(user, modules.length);
  const days = getDaysSinceActivation(user);
  const done = getCourseDone();

  const todayMod = modules.slice(0, unlockedCount).find(m => !done.includes(m.id));

  let el = $('#todayCard');
  if (!el) {
    const container = $('#courseArea');
    const header = container?.querySelector('.care-plan-header');
    el = document.createElement('div');
    el.id = 'todayCard';
    if (header) header.after(el); else container?.prepend(el);
  }

  if (!todayMod) {
    const nextLocked = modules[unlockedCount];
    if (nextLocked) {
      const daysLeft = daysUntilUnlock(unlockedCount, user);
      el.innerHTML = `
        <div class="today-card today-waiting">
          <div class="today-icon">⏳</div>
          <div class="today-body">
            <p class="today-eyebrow">Próximo módulo</p>
            <b class="today-title">${nextLocked.title}</b>
            <p class="today-desc">Disponível em <strong>${daysLeft} dia${daysLeft !== 1 ? 's' : ''}</strong>. Continue praticando o que aprendeu.</p>
          </div>
        </div>`;
    } else {
      el.innerHTML = `
        <div class="today-card today-done-all">
          <div class="today-icon">🏆</div>
          <div class="today-body">
            <p class="today-eyebrow">Curso concluído</p>
            <b class="today-title">Parabéns! Você completou todos os módulos.</b>
            <p class="today-desc">Continue revisando e mantendo sua rotina.</p>
          </div>
        </div>`;
    }
    return;
  }

  el.innerHTML = `
    <div class="today-card">
      <div class="today-icon">🎯</div>
      <div class="today-body">
        <p class="today-eyebrow">Módulo do dia — Dia ${days + 1}</p>
        <b class="today-title">${todayMod.title}</b>
        <p class="today-desc">${todayMod.desc}</p>
      </div>
      <button class="btn primary today-btn" onclick="openModuleModal('${todayMod.id}','${gender}')">Abrir agora</button>
    </div>`;
}

function renderCourseModules(gender, user) {
  const grid = $('#courseModulesGrid');
  if (!grid) return;
  if (!user) user = readJson('lm_user', {});
  const modules = getCourseModules(gender);
  const done = getCourseDone();
  const unlockedCount = getUnlockedCount(user, modules.length);

  grid.innerHTML = modules.map((mod, idx) => {
    const isLocked = idx >= unlockedCount;
    const isDone = !isLocked && done.includes(mod.id);
    const daysLeft = isLocked ? daysUntilUnlock(idx, user) : 0;
    const genderBadge = mod.id.endsWith('_male') ? '♂ Masculino' : mod.id.endsWith('_female') ? '♀ Feminino' : '';

    if (isLocked) {
      return `
      <div class="module-card-course locked">
        <div class="card-top">
          <div class="card-meta">
            <span class="card-tag ${tagClass(mod.tag)}">${tagLabel(mod.tag)}</span>
            ${genderBadge ? `<span class="card-gender-badge">${genderBadge}</span>` : ''}
            <span class="badge-locked">🔒 Em ${daysLeft}d</span>
          </div>
          <h3>${mod.title}</h3>
          <p>${mod.desc}</p>
          <div class="card-info">
            <span>⏱ ${mod.time}</span>
            <span>📅 Disponível em ${daysLeft} dia${daysLeft !== 1 ? 's' : ''}</span>
          </div>
        </div>
        <div class="card-bottom">
          <button class="btn secondary" disabled>🔒 Bloqueado</button>
        </div>
      </div>`;
    }

    return `
    <div class="module-card-course ${isDone ? 'done' : ''}" data-module-id="${mod.id}">
      <div class="card-top">
        <div class="card-meta">
          <span class="card-tag ${tagClass(mod.tag)}">${tagLabel(mod.tag)}</span>
          ${genderBadge ? `<span class="card-gender-badge">${genderBadge}</span>` : ''}
          ${isDone ? '<span class="badge-done">✓ Concluído</span>' : '<span class="badge-new">● Disponível</span>'}
        </div>
        <h3>${mod.title}</h3>
        <p>${mod.desc}</p>
        <div class="card-info">
          <span>⏱ ${mod.time}</span>
          <span>★ ${mod.importance}</span>
        </div>
      </div>
      <div class="card-bottom">
        <button class="btn ${isDone ? 'secondary' : 'primary'}" onclick="openModuleModal('${mod.id}','${gender}')">${isDone ? 'Revisar módulo' : 'Abrir módulo'}</button>
      </div>
    </div>`;
  }).join('');
}

function openModuleModal(moduleId, gender) {
  activeModuleId = moduleId;
  const content = buildModuleContent(moduleId, gender);
  $('#modalEyebrow').textContent = content.eyebrow;
  $('#modalTitle').textContent = content.title;
  $('#modalIntro').textContent = content.intro;
  $('#modalBody').innerHTML = content.body;
  // Restaurar checkboxes
  restoreModChecks();
  // Listener nos checkboxes do modal
  $$('#modalBody [data-mod-check]').forEach(inp => {
    inp.addEventListener('change', () => {
      const checks = getModChecks();
      const key = `${inp.dataset.modCheck}_${inp.dataset.item}`;
      checks[key] = inp.checked;
      setModChecks(checks);
    });
  });
  const done = getCourseDone();
  $('#modalComplete').textContent = done.includes(moduleId) ? '✓ Módulo já concluído' : 'Marcar como concluído';
  $('#moduleDialog').showModal();
}

function restoreModChecks() {
  const checks = getModChecks();
  $$('#modalBody [data-mod-check]').forEach(inp => {
    const key = `${inp.dataset.modCheck}_${inp.dataset.item}`;
    if (checks[key]) inp.checked = true;
  });
}

$('#moduleClose')?.addEventListener('click', () => $('#moduleDialog')?.close());
$('#modalClose2')?.addEventListener('click', () => $('#moduleDialog')?.close());
$('#modalComplete')?.addEventListener('click', () => {
  if (!activeModuleId) return;
  const done = getCourseDone();
  if (!done.includes(activeModuleId)) done.push(activeModuleId);
  setCourseDone(done);
  $('#moduleDialog')?.close();
  const profile = readJson('lm_profile', {});
  const user = readJson('lm_user', {});
  renderCourseArea(profile, user);
});

function updateCourseProgress(gender, user) {
  if (!user) user = readJson('lm_user', {});
  const modules = getCourseModules(gender);
  const unlockedCount = getUnlockedCount(user, modules.length);
  const done = getCourseDone().filter(id => modules.some(m => m.id === id));
  const unlockedDone = done.filter(id => {
    const idx = modules.findIndex(m => m.id === id);
    return idx < unlockedCount;
  });
  const pct = unlockedCount ? Math.round((unlockedDone.length / unlockedCount) * 100) : 0;
  const days = getDaysSinceActivation(user);
  $('#courseProgressPct').textContent = `${pct}%`;
  $('#courseProgressLabel').textContent = `${unlockedDone.length} de ${unlockedCount} módulos liberados concluídos`;
  $('#courseProgressCount').textContent = `${unlockedCount}/${modules.length} liberados`;
  $('#courseProgressBar').style.width = `${pct}%`;
  $('#progressPercent').textContent = `${pct}%`;
  $('#lessonCount').textContent = `${unlockedDone.length}/${unlockedCount}`;
  // Mostra dia atual na quick-stat
  const dayEl = $('#currentDay');
  if (dayEl) dayEl.textContent = `Dia ${days + 1}`;
}

// ─── Painel Diário ────────────────────────────────────────────────────────────
function renderDailyPanel(gender) {
  const tasks = getDailyTasks(gender);
  const today = new Date().toDateString();
  const saved = getDailyDone();
  // Limpa tarefas de outro dia
  if (saved._date !== today) { writeJson('lm_daily', { _date: today }); }
  const fresh = getDailyDone();

  const renderList = (items, containerId) => {
    const el = $(`#${containerId}`);
    if (!el) return;
    el.innerHTML = items.map(task => {
      const key = `${containerId}_${task}`;
      const isDone = !!fresh[key];
      return `<div class="daily-task ${isDone?'done-task':''}" onclick="toggleDailyTask('${containerId}','${task.replace(/'/g,"\\'")}',this)">
        <input type="checkbox" ${isDone?'checked':''} onclick="event.stopPropagation();toggleDailyTask('${containerId}','${task.replace(/'/g,"\\'")}',this.closest('.daily-task'))">
        <span>${task}</span>
      </div>`;
    }).join('');
  };
  renderList(tasks.morning, 'dailyTasksGrid');
  renderList(tasks.night, 'dailyNightGrid');
}

window.toggleDailyTask = function(containerId, task, el) {
  const key = `${containerId}_${task}`;
  const saved = getDailyDone();
  saved[key] = !saved[key];
  setDailyDone(saved);
  el.classList.toggle('done-task', !!saved[key]);
  el.querySelector('input[type=checkbox]').checked = !!saved[key];
};

// ─── Jornada 14 dias ──────────────────────────────────────────────────────────
function renderJourney() {
  const grid = $('#journeyGrid');
  if (!grid) return;
  const done = getJourneyDone();
  grid.innerHTML = JOURNEY_DAYS.map(d => {
    const isDone = done.includes(d.day);
    return `<div class="journey-day ${isDone?'day-done':''}">
      <div class="day-num">${d.day}</div>
      <div class="day-content">
        <b>Dia ${d.day} — ${d.title}</b>
        <p>${d.desc}</p>
        <div class="day-check">
          <input type="checkbox" id="jday-${d.day}" ${isDone?'checked':''} onchange="toggleJourneyDay(${d.day},this)">
          <label for="jday-${d.day}">${isDone?'Concluído':'Marcar como feito'}</label>
        </div>
      </div>
    </div>`;
  }).join('');
}

window.toggleJourneyDay = function(day, el) {
  const done = getJourneyDone();
  const idx = done.indexOf(day);
  if (idx >= 0) done.splice(idx, 1); else done.push(day);
  setJourneyDone(done);
  const card = el.closest('.journey-day');
  card.classList.toggle('day-done', el.checked);
  el.nextElementSibling.textContent = el.checked ? 'Concluído' : 'Marcar como feito';
};

// ─── Abas do curso ────────────────────────────────────────────────────────────
function initCourseTabs() {
  $$('[data-tab-target]').forEach(btn => {
    btn.addEventListener('click', () => {
      $$('[data-tab-target]').forEach(b => b.classList.toggle('active', b === btn));
      $$('.tab-panel').forEach(p => p.classList.toggle('active', p.id === btn.dataset.tabTarget));
    });
  });
}

// ─── Diagnóstico e dashboard ──────────────────────────────────────────────────
function calculateBMI(weight, heightCm) { const h = heightCm / 100; return weight / (h * h); }
function bmiLabel(bmi) {
  if (bmi < 18.5) return 'baixo peso';
  if (bmi < 25)   return 'faixa comum';
  if (bmi < 30)   return 'sobrepeso';
  return 'atenção à saúde';
}

function chooseRoute(data) {
  const bmi = calculateBMI(data.weight, data.height);
  if (data.goal==='estilo'||data.styleFocus==='pele'||data.styleFocus==='roupa'||data.styleFocus==='postura') return 'styleFirst';
  if (data.biotype==='ecto'||data.goal==='massa'||data.bodyType==='magro'||bmi<18.5) return 'massStart';
  if (data.biotype==='endo'||data.goal==='emagrecer'||data.bodyType==='acima'||bmi>=28) return 'healthCut';
  return 'definition';
}

function saveProfile(data) {
  const routeKey = chooseRoute(data);
  const bmi = calculateBMI(data.weight, data.height);
  writeJson('lm_profile', { ...data, routeKey, bmi:bmi.toFixed(1), bmiLabel:bmiLabel(bmi), generatedAt:new Date().toISOString() });
}

function renderProfilePanel(user, profile={}) {
  if (!$('#profilePanel')) return;
  $('#profileName').textContent = user.name||'--';
  $('#profileEmail').textContent = user.email||'--';
  $('#profilePlan').textContent = user.plan||'--';
  $('#profileStatus').textContent = user.permanent ? 'Vitalício' : 'Ativo';
  $('#profileKey').textContent = user.key||'--';
  $('#profileValidity').textContent = user.permanent ? 'Vitalícia' : (user.expiresAt ? new Date(user.expiresAt).toLocaleDateString('pt-BR') : '--');
  $('#profileActivated').textContent = user.activatedAt ? new Date(user.activatedAt).toLocaleDateString('pt-BR') : '--';
  $('#profileGender').textContent = genderLabel(profile.gender);
  $('#profileBiotype').textContent = biotypeLabel(profile.biotype);
  $('#profileMeasures').textContent = profile.weight&&profile.height ? `${profile.weight}kg / ${profile.height}cm` : 'Diagnóstico pendente';
  $('#profileGoal').textContent = profile.goal ? goalLabel(profile.goal) : 'Diagnóstico pendente';
}

function renderDashboard() {
  const user = guardDashboard();
  if (!user) return;

  $('#studentName').textContent = user.name||'Aluno';
  $('#accountPlan').textContent = formatAccessInfo(user);
  $('#accountStatus').textContent = user.permanent ? 'Vitalício' : 'Ativo';
  $('#accountExpire').textContent = user.permanent ? 'Não expira' : `Expira em: ${new Date(user.expiresAt).toLocaleDateString('pt-BR')}`;

  const profile = readJson('lm_profile', {});
  renderProfilePanel(user, profile);

  if (!profile.routeKey) {
    $('#courseArea')?.classList.add('hidden');
    $('#routeShort').textContent = 'Pendente';
    showWelcomeSequence();
    return;
  }

  document.body.dataset.gender = profile.gender || 'male';
  $('#welcomeFlow')?.classList.add('hidden');
  $('#calculationFlow')?.classList.add('hidden');
  $('#onboarding')?.classList.add('hidden');

  const gLabel = profile.gender === 'female' ? 'Feminino' : 'Masculino';
  $('#routeShort').textContent = gLabel;

  renderCourseArea(profile, user);
  initCourseTabs();
}

// ─── Fluxo de diagnóstico ─────────────────────────────────────────────────────
let welcomeTimer = null, currentQuestionStep = 1, pendingProfile = null;

function showWelcomeSequence() {
  const welcome = $('#welcomeFlow'), onboarding = $('#onboarding'), course = $('#courseArea');
  if (!welcome||!onboarding) return;
  document.body.classList.add('diagnosis-mode');
  course?.classList.add('hidden');
  $('#calculationFlow')?.classList.add('hidden');
  onboarding.classList.add('hidden');
  welcome.classList.remove('hidden'); welcome.classList.add('show');
}
function showQuestions() {
  clearTimeout(welcomeTimer);
  document.body.classList.add('diagnosis-mode');
  $('#welcomeFlow')?.classList.add('hidden');
  $('#calculationFlow')?.classList.add('hidden');
  $('#onboarding')?.classList.remove('hidden'); $('#onboarding')?.classList.add('show');
  setQuestionStep(1);
}
function showCalculationThenResult(data) {
  pendingProfile = data;
  document.body.classList.add('diagnosis-mode');
  $('#onboarding')?.classList.add('hidden');
  $('#welcomeFlow')?.classList.add('hidden');
  $('#courseArea')?.classList.add('hidden');
  $('#calculationFlow')?.classList.remove('hidden'); $('#calculationFlow')?.classList.add('show');
  window.scrollTo({ top:0, behavior:'smooth' });
  clearTimeout(welcomeTimer);
  welcomeTimer = setTimeout(() => {
    saveProfile(pendingProfile); pendingProfile = null;
    $('#calculationFlow')?.classList.add('hidden');
    document.body.classList.remove('diagnosis-mode');
    renderDashboard();
    window.scrollTo({ top:0, behavior:'smooth' });
  }, 1900);
}
function setQuestionStep(step) {
  const total = $$('.question-step').length||1;
  step = Math.max(1, Math.min(step, total));
  currentQuestionStep = step;
  $$('.question-step').forEach(s => s.classList.toggle('active', Number(s.dataset.step)===step));
  if ($('#currentQuestion')) $('#currentQuestion').textContent = step;
  if ($('#totalQuestions')) $('#totalQuestions').textContent = total;
  if ($('#quizBar')) $('#quizBar').style.width = `${Math.round((step/total)*100)}%`;
  const active = $(`.question-step[data-step="${step}"]`);
  if ($('#questionHint')) $('#questionHint').textContent = active?.dataset.hint||'Continue respondendo.';
  $('#onboarding')?.scrollIntoView({ behavior:'smooth', block:'start' });
}
function validateQuestionStep(step) {
  const section = $(`.question-step[data-step="${step}"]`);
  const fields = section ? [...section.querySelectorAll('input[required],select[required],textarea[required]')] : [];
  const invalid = fields.find(f => !f.value);
  if (invalid) {
    if (invalid.type==='hidden') { const grid=$(`.choice-grid[data-target="${invalid.id}"]`); grid?.classList.add('needs-choice'); grid?.scrollIntoView({behavior:'smooth',block:'center'}); return false; }
    invalid.reportValidity(); invalid.focus(); return false;
  }
  return true;
}
function collectQuizData() {
  return {
    gender: $('#gender').value||localStorage.getItem('lm_gender')||'male',
    weight:+$('#weight').value, height:+$('#height').value, age:+$('#age').value,
    waist:+$('#waist').value, biotype:$('#biotype').value, bodyType:$('#bodyType').value,
    experience:$('#experience').value, trainingDays:$('#trainingDays').value,
    sleep:$('#sleep').value, goal:$('#goal').value, time:$('#time').value,
    styleFocus:$('#styleFocus').value, difficulty:($('#difficulty')?.value||'').trim()
  };
}
function firstMissingStep() {
  const required = [['gender',0],['weight',1],['height',2],['age',3],['waist',4],['biotype',5],['bodyType',6],['experience',7],['trainingDays',8],['sleep',9],['goal',10],['time',11],['styleFocus',12]];
  const missing = required.find(([id]) => !String($(`#${id}`)?.value||'').trim());
  return missing ? missing[1] : null;
}
function finishQuiz() {
  const ms = firstMissingStep();
  if (ms !== null) { if (ms===0) { showWelcomeSequence(); return; } setQuestionStep(ms); validateQuestionStep(ms); return; }
  showCalculationThenResult(collectQuizData());
}

$('#finishQuiz')?.addEventListener('click', finishQuiz);
$('#profileForm')?.addEventListener('submit', e => { e.preventDefault(); finishQuiz(); });
$('#skipWelcome')?.addEventListener('click', showQuestions);

$$('[data-gender]').forEach(btn => btn.addEventListener('click', () => {
  const gender = btn.dataset.gender;
  $('#gender').value = gender;
  localStorage.setItem('lm_gender', gender);
  document.body.dataset.gender = gender;
  $$('[data-gender]').forEach(el => el.classList.toggle('selected', el===btn));
  showQuestions();
}));

$$('[data-biotype]').forEach(btn => btn.addEventListener('click', () => {
  $('#biotype').value = btn.dataset.biotype;
  $('#bodyTypeCards')?.classList.remove('needs-choice');
  $$('[data-biotype]').forEach(el => el.classList.toggle('selected', el===btn));
}));

$$('[data-choice-target]').forEach(btn => btn.addEventListener('click', () => {
  const target=btn.dataset.choiceTarget, value=btn.dataset.choiceValue;
  const input=$(`#${target}`); if (!input) return;
  input.value=value;
  btn.closest('.choice-grid')?.classList.remove('needs-choice');
  $$(`[data-choice-target="${target}"]`).forEach(el => el.classList.toggle('selected', el===btn));
  window.setTimeout(() => setQuestionStep(currentQuestionStep+1), 260);
}));

$$('[data-next-step]').forEach(btn => btn.addEventListener('click', () => {
  if (!validateQuestionStep(currentQuestionStep)) return;
  setQuestionStep(Number(btn.dataset.nextStep));
}));
$$('[data-prev-step]').forEach(btn => btn.addEventListener('click', () => setQuestionStep(Number(btn.dataset.prevStep))));

$('#redoProfile')?.addEventListener('click', () => { localStorage.removeItem('lm_profile'); localStorage.removeItem('lm_course_done'); $('#courseArea')?.classList.add('hidden'); showWelcomeSequence(); });
$('#profileRedo')?.addEventListener('click', () => { localStorage.removeItem('lm_profile'); localStorage.removeItem('lm_course_done'); $('#courseArea')?.classList.add('hidden'); showWelcomeSequence(); });
$('#logout')?.addEventListener('click', () => { localStorage.removeItem('lm_user'); location.href='index.html'; });

// ─── Reveal animation ─────────────────────────────────────────────────────────
if ('IntersectionObserver' in window) {
  const observer = new IntersectionObserver(entries => entries.forEach(e => { if (e.isIntersecting) e.target.classList.add('show'); }), { threshold:.12 });
  $$('.reveal').forEach(el => observer.observe(el));
} else {
  $$('.reveal').forEach(el => el.classList.add('show'));
}

// ─── Init ─────────────────────────────────────────────────────────────────────
if (location.pathname.includes('dashboard')) renderDashboard();
