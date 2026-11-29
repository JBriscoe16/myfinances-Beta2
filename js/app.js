/* MyFinances TTU — Beta 2.
   Browser-local accounts with salted PBKDF2 password verification.
   Not secure hosted authentication: accounts and financial entries stay on this browser. */
(() => {
  'use strict';
  const ACCOUNTS_KEY = 'myfinances-beta2-accounts-v2';
  const SESSION_KEY = 'myfinances-beta2-signed-in-v2';
  const categories = ['Housing', 'Food', 'Books', 'Transportation', 'Entertainment', 'Other'];
  const protectedPages = new Set(['dashboard', 'budget', 'goals', 'profile']);
  const page = document.body.dataset.page;
  let activeEmail = '';
  let data = null;

  const el = id => document.getElementById(id);
  const money = value => new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format(Number(value) || 0);
  const today = () => {
    const d = new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  };
  const thisMonth = () => today().slice(0, 7);
  const num = value => Number.isFinite(Number(value)) ? Math.max(0, Number(value)) : 0;
  const has = value => value !== null && value !== undefined && value !== '';
  const id = () => typeof crypto.randomUUID === 'function' ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`;
  const newData = (name, email) => ({
    profile: { name, email, income: null, savings: null },
    limits: {}, transactions: [], incomes: [], goals: []
  });
  function accounts() {
    try {
      const result = JSON.parse(localStorage.getItem(ACCOUNTS_KEY) || '{}');
      return result && typeof result === 'object' && !Array.isArray(result) ? result : {};
    } catch (_) { return {}; }
  }
  function putAccounts(value) {
    localStorage.setItem(ACCOUNTS_KEY, JSON.stringify(value));
  }
  function getEmail() {
    try { return sessionStorage.getItem(SESSION_KEY) || ''; } catch (_) { return ''; }
  }
  function setEmail(email) { sessionStorage.setItem(SESSION_KEY, email); }
  function authData() {
    const email = getEmail(), stored = accounts()[email];
    return stored && stored.data && stored.data.profile ? { email, data: stored.data } : null;
  }
  function save() {
    if (!activeEmail || !data) return;
    try {
      const all = accounts();
      if (!all[activeEmail]) throw new Error('Account not found');
      all[activeEmail].data = data;
      putAccounts(all);
    } catch (_) { toast('Unable to save. Check your browser storage settings.'); }
  }
  function element(tag, cls, text) {
    const x = document.createElement(tag);
    if (cls) x.className = cls;
    if (text !== undefined) x.textContent = String(text);
    return x;
  }
  function text(id, value) { if (el(id)) el(id).textContent = value; }
  function toast(message) {
    const x = el('toast');
    if (!x) return;
    x.textContent = message;
    x.classList.add('visible');
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => x.classList.remove('visible'), 3500);
  }
  function formError(id, message) {
    const x = el(id);
    if (!x) return;
    x.textContent = message;
    x.hidden = !message;
  }
  function openDialog(name, goalId) {
    const x = el(name);
    if (!x) return;
    if (goalId) x.dataset.goalId = goalId;
    if (!x.open) x.showModal();
    x.querySelector('input')?.focus();
  }
  function logout() {
    try { sessionStorage.removeItem(SESSION_KEY); } catch (_) { /* no session */ }
    location.href = 'index.html';
  }

  // Secure hash primitive for local password comparison; no plaintext passwords are stored.
  // This does NOT turn browser storage into a secure multi-device account service.
  function hex(bytes) { return Array.from(bytes, n => n.toString(16).padStart(2, '0')).join(''); }
  function fromHex(str) { return new Uint8Array(str.match(/.{2}/g).map(x => parseInt(x, 16))); }
  async function passwordHash(password, saltHex) {
    if (!crypto?.subtle) throw new Error('Password verification requires HTTPS or localhost.');
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
    const hash = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: fromHex(saltHex), iterations: 180000, hash: 'SHA-256' }, key, 256);
    return hex(new Uint8Array(hash));
  }
  async function signup(e) {
    e.preventDefault();
    const form = e.currentTarget, fd = new FormData(form);
    const name = String(fd.get('name') || '').trim();
    const email = String(fd.get('email') || '').trim().toLowerCase();
    const password = String(fd.get('password') || ''), confirmation = String(fd.get('confirmPassword') || '');
    formError('signup-error', '');
    if (!name || !email || password.length < 8) return formError('signup-error', 'Please complete all fields. Passwords need at least 8 characters.');
    if (password !== confirmation) return formError('signup-error', 'Your passwords do not match.');
    const all = accounts();
    if (all[email]) return formError('signup-error', 'An account with this email already exists. Log in instead.');
    const button = form.querySelector('[type=submit]'); button.disabled = true;
    try {
      const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
      const hash = await passwordHash(password, salt);
      // Recheck in case a second tab created the account while we were deriving the hash.
      const updated = accounts();
      if (updated[email]) { formError('signup-error', 'This email is already registered.'); return; }
      const starting = newData(name, email);
      if (String(fd.get('income') || '').trim() !== '') starting.profile.income = num(fd.get('income'));
      for (const cat of categories) {
        if (String(fd.get(cat) || '').trim() !== '') starting.limits[cat] = num(fd.get(cat));
      }
      updated[email] = { salt, hash, data: starting };
      putAccounts(updated);
      setEmail(email);
      location.href = 'dashboard.html';
    } catch (err) {
      formError('signup-error', err?.message || 'Account could not be created.');
    } finally { button.disabled = false; }
  }
  async function login(e) {
    e.preventDefault();
    const form = e.currentTarget, fd = new FormData(form);
    const email = String(fd.get('email') || '').trim().toLowerCase();
    const password = String(fd.get('password') || '');
    const stored = accounts()[email];
    formError('login-error', '');
    if (!stored) return formError('login-error', 'Email or password is incorrect.');
    const button = form.querySelector('[type=submit]'); button.disabled = true;
    try {
      const attempted = await passwordHash(password, stored.salt);
      if (attempted !== stored.hash) return formError('login-error', 'Email or password is incorrect.');
      setEmail(email);
      const requested = new URLSearchParams(location.search).get('next');
      const valid = ['dashboard.html', 'budget.html', 'goals.html', 'profile.html'];
      location.href = valid.includes(requested) ? requested : 'dashboard.html';
    } catch (err) {
      formError('login-error', err?.message || 'Log in failed.');
    } finally { button.disabled = false; }
  }
  function signInHeader(signedIn) {
    document.body.classList.toggle('logged-out', !signedIn);
    const cta = el('header-cta');
    if (cta && signedIn) {
      cta.textContent = 'Log out';
      cta.href = 'index.html';
      cta.addEventListener('click', e => { e.preventDefault(); logout(); });
    }
    if (signedIn && el('site-nav')) {
      const b = element('button', 'mobile-logout', 'Log out');
      b.type = 'button'; b.addEventListener('click', logout);
      el('site-nav').append(b);
    }
    if (signedIn && page === 'home') {
      const section = el('login-form')?.closest('.auth-card');
      if (section) {
        section.replaceChildren();
        section.append(element('h2', '', 'Welcome back!'));
        section.append(element('p', 'muted', 'Your budget and savings are ready when you are.'));
        const a = element('a', 'btn btn-primary', 'Open Dashboard');
        a.href = 'dashboard.html'; section.append(a);
      }
    }
  }
  function monthExpenses() { return data.transactions.filter(t => String(t.date || '').slice(0, 7) === thisMonth()); }
  function spent() { return monthExpenses().reduce((sum, t) => sum + num(t.amount), 0); }
  function categorySpent(cat) { return monthExpenses().filter(t => t.category === cat).reduce((sum, t) => sum + num(t.amount), 0); }
  function monthIncomes() { return data.incomes.filter(t => String(t.date || '').slice(0, 7) === thisMonth()); }
  function incomeKnown() { return has(data.profile.income) || monthIncomes().length > 0; }
  function incomeAmount() { return (has(data.profile.income) ? num(data.profile.income) : 0) + monthIncomes().reduce((sum, t) => sum + num(t.amount), 0); }
  function limitsKnown() { return Object.values(data.limits).some(has); }
  function limitTotal() { return categories.reduce((sum, c) => sum + (has(data.limits[c]) ? num(data.limits[c]) : 0), 0); }
  function usedCategories() { return categories.filter(c => has(data.limits[c]) || categorySpent(c) > 0); }
  function emptyMessage(message) { return element('p', 'empty-message', message); }
  function renderBar(cat) {
    const used = categorySpent(cat), limitExists = has(data.limits[cat]), limit = num(data.limits[cat]);
    const block = element('div', 'budget-row');
    const line = element('div', 'bar-head');
    line.append(element('strong', '', cat), element('span', '', limitExists ? `${money(used)} / ${money(limit)}` : used > 0 ? `${money(used)} spent · no limit` : '—'));
    block.append(line);
    {
      const progress = element('div', 'progress');
      const percent = limit > 0 ? Math.min(100, Math.round(used / limit * 100)) : used > 0 ? 100 : 0;
      progress.setAttribute('role', 'progressbar');
      progress.setAttribute('aria-label', `${cat} budget used`);
      progress.setAttribute('aria-valuemin', '0');
      progress.setAttribute('aria-valuemax', '100');
      progress.setAttribute('aria-valuenow', String(percent));
      const fill = element('i', limitExists && used > limit ? 'over' : '');
      fill.style.width = `${percent}%`;
      progress.append(fill); block.append(progress);
    }
    return block;
  }
  function renderTransactions(target, removable = false, limit = 0) {
    const tbody = el(target);
    if (!tbody) return;
    tbody.replaceChildren();
    const list = monthExpenses().slice().sort((a, b) => b.date.localeCompare(a.date) || (b.createdAt || 0) - (a.createdAt || 0));
    if (!list.length) {
      const tr = element('tr'), td = element('td', 'empty-message', 'No expenses added yet.');
      td.colSpan = removable ? 5 : 4; tr.append(td); tbody.append(tr); return;
    }
    for (const t of limit > 0 ? list.slice(0, limit) : list) {
      const tr = element('tr');
      for (const val of [t.date, t.description, t.category]) tr.append(element('td', '', val));
      tr.append(element('td', 'numeric negative', money(t.amount)));
      if (removable) {
        const td = element('td', 'numeric');
        const actions = element('div', 'table-actions');
        const edit = element('button', 'small-button', 'Edit');
        edit.type = 'button'; edit.setAttribute('aria-label', `Edit expense ${t.description}`);
        edit.addEventListener('click', () => startEditExpense(t));
        const remove = element('button', 'small-button danger', 'Remove');
        remove.type = 'button'; remove.setAttribute('aria-label', `Remove expense ${t.description}`);
        remove.addEventListener('click', () => {
          if (!confirm(`Remove ${t.description}?`)) return;
          data.transactions = data.transactions.filter(x => x.id !== t.id);
          save(); render(); toast('Expense removed');
        });
        actions.append(edit, remove); td.append(actions); tr.append(td);
      }
      tbody.append(tr);
    }
  }
  function startAddExpense() {
    const dialog = el('expense-dialog');
    const form = el('expense-form');
    delete dialog.dataset.editId;
    form.reset();
    form.elements.namedItem('date').value = today();
    text('expense-title', 'Add an expense');
    form.querySelector('[type="submit"]').textContent = 'Save expense';
    openDialog('expense-dialog');
  }
  function startEditExpense(transaction) {
    const dialog = el('expense-dialog');
    const form = el('expense-form');
    dialog.dataset.editId = transaction.id;
    form.elements.namedItem('description').value = transaction.description;
    form.elements.namedItem('category').value = transaction.category;
    form.elements.namedItem('amount').value = transaction.amount;
    form.elements.namedItem('date').value = transaction.date;
    text('expense-title', 'Edit expense');
    form.querySelector('[type="submit"]').textContent = 'Save changes';
    openDialog('expense-dialog');
  }
  function startAddGoal() {
    const dialog = el('goal-dialog');
    delete dialog.dataset.editId;
    const form = el('goal-form');
    form.reset();
    el('goal-saved-label').hidden = false;
    text('goal-title', 'New savings goal');
    form.querySelector('[type="submit"]').textContent = 'Save goal';
    openDialog('goal-dialog');
  }
  function startEditGoal(goal) {
    const dialog = el('goal-dialog');
    dialog.dataset.editId = goal.id;
    const form = el('goal-form');
    form.reset();
    form.elements.namedItem('name').value = goal.name;
    form.elements.namedItem('target').value = goal.target;
    // Existing savings stay unchanged while editing the name or target.
    el('goal-saved-label').hidden = true;
    text('goal-title', 'Edit savings goal');
    form.querySelector('[type="submit"]').textContent = 'Save changes';
    openDialog('goal-dialog');
  }
  function renderDashboard() {
    text('welcome-name', data.profile.name.split(' ')[0] || 'there');
    text('stat-balance', incomeKnown() ? money(incomeAmount() - spent()) : '—');
    text('stat-income', incomeKnown() ? money(incomeAmount()) : '—');
    text('stat-spent', monthExpenses().length ? money(spent()) : '—');
    text('stat-saved', data.goals.length ? money(data.goals.reduce((sum, g) => sum + num(g.saved), 0)) : '—');
    const bars = el('dashboard-bars');
    if (bars) {
      bars.replaceChildren();
      const cats = categories.filter(c => categorySpent(c) > 0);
      if (!cats.length) bars.append(emptyMessage('No spending recorded yet. Add an expense to see your chart.'));
      else {
        const maximum = Math.max(...cats.map(c => categorySpent(c)), 1);
        for (const cat of cats) {
          const col = element('div', 'category-column');
          const bar = element('div', 'column-bar');
          bar.style.height = `${Math.max(7, Math.round(categorySpent(cat) / maximum * 148))}px`;
          bar.title = `${cat}: ${money(categorySpent(cat))}`;
          col.append(bar, element('span', 'column-label', cat));
          bars.append(col);
        }
      }
    }
    renderTransactions('dashboard-transactions', false, 5);
  }
  function renderBudget() {
    text('display-month', new Date().toLocaleDateString('en-US', { month: 'long', year: 'numeric' }));
    text('budget-total', limitsKnown() ? money(limitTotal()) : '—');
    text('budget-spent', monthExpenses().length ? money(spent()) : '—');
    text('budget-remaining', limitsKnown() ? money(limitTotal() - spent()) : '—');
    const list = el('budget-list');
    if (list) list.replaceChildren(...categories.map(renderBar));
    const warning = el('budget-warning');
    if (warning) {
      const over = categories.filter(c => has(data.limits[c]) && categorySpent(c) > num(data.limits[c]));
      warning.hidden = !over.length;
      warning.textContent = over.length ? `Over your limit in: ${over.join(', ')}.` : '';
    }
    renderTransactions('budget-transactions', true);
  }
  function renderGoals() {
    const trend = el('goals-trends');
    if (trend) {
      trend.replaceChildren();
      const now = new Date();
      const months = Array.from({ length: 6 }, (_, i) => {
        const d = new Date(now.getFullYear(), now.getMonth() - (5 - i), 1);
        const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
        const total = data.transactions.filter(t => String(t.date || '').slice(0, 7) === key).reduce((sum, t) => sum + num(t.amount), 0);
        return { name: d.toLocaleString('en-US', { month: 'short' }), total };
      });
      if (!months.some(m => m.total > 0)) trend.append(emptyMessage('Add some expenses to see your spending trend.'));
      else {
        const graph = element('div', 'trend-months');
        const maximum = Math.max(...months.map(m => m.total), 1);
        months.forEach(m => {
          const col = element('div', 'trend-month');
          const bar = element('div', 'trend-bar');
          bar.style.height = `${Math.max(3, Math.round(m.total / maximum * 112))}px`;
          bar.title = `${m.name}: ${money(m.total)}`;
          if (m.total > 0) col.append(element('span', 'trend-value', money(m.total)));
          col.append(bar, element('span', '', m.name));
          graph.append(col);
        });
        trend.append(graph);
      }
    }
    const list = el('goals-list');
    if (!list) return;
    list.replaceChildren();
    if (!data.goals.length) list.append(emptyMessage('You have no savings goals yet. Click “Add goal” to create one.'));
    for (const g of data.goals) {
      const percent = g.target ? Math.min(100, Math.round(num(g.saved) / num(g.target) * 100)) : 0;
      const card = element('article', 'goal-card');
      const head = element('div', 'goal-header');
      const name = element('h3', '', g.name);
      const actions = element('div', 'goal-actions');
      const edit = element('button', 'small-button', 'Edit');
      edit.type = 'button';
      edit.setAttribute('aria-label', `Edit savings goal ${g.name}`);
      edit.addEventListener('click', () => startEditGoal(g));
      const del = element('button', 'small-button danger', 'Remove');
      del.type = 'button';
      del.setAttribute('aria-label', `Remove savings goal ${g.name}`);
      del.addEventListener('click', () => { if (!confirm(`Remove ${g.name}?`)) return; data.goals = data.goals.filter(x => x.id !== g.id); save(); render(); toast('Goal removed'); });
      actions.append(edit, del);
      head.append(name, actions);
      card.append(head, element('p', 'muted', `${money(g.saved)} of ${money(g.target)} saved`));
      const progress = element('div', 'progress');
      progress.setAttribute('role', 'progressbar');
      progress.setAttribute('aria-valuemin', '0'); progress.setAttribute('aria-valuemax', '100');
      progress.setAttribute('aria-valuenow', String(percent)); progress.setAttribute('aria-label', `${g.name} progress`);
      const fill = element('i'); fill.style.width = `${percent}%`; progress.append(fill); card.append(progress);
      const foot = element('div', 'goal-foot');
      foot.append(element('span', '', `${percent}% complete`));
      const add = element('button', 'small-button', 'Add savings'); add.type = 'button';
      add.addEventListener('click', () => openDialog('contribute-dialog', g.id));
      foot.append(add); card.append(foot); list.append(card);
    }
  }
  function renderProfile() {
    const form = el('profile-form');
    if (!form) return;
    for (const key of ['name', 'email', 'income', 'savings']) {
      form.elements.namedItem(key).value = has(data.profile[key]) ? String(data.profile[key]) : '';
    }
  }
  function render() {
    if (!data) return;
    renderDashboard(); renderBudget(); renderGoals(); renderProfile();
  }
  function addDialogs() {
    const root = element('div');
    root.innerHTML = `
      <dialog id="expense-dialog" aria-labelledby="expense-title"><div class="dialog-header"><h2 id="expense-title">Add an expense</h2><button type="button" class="dialog-close" aria-label="Close dialog">×</button></div>
        <form id="expense-form" class="stack-form"><label>Description<input name="description" maxlength="80" placeholder="What did you buy?" required></label>
        <label>Category<select name="category">${categories.map(c => `<option value="${c}">${c}</option>`).join('')}</select></label>
        <label>Amount ($)<input name="amount" type="number" min="0.01" max="1000000" step="0.01" required></label><label>Date<input name="date" type="date" required></label>
        <button type="submit" class="btn btn-primary">Save expense</button></form></dialog>
      <dialog id="income-dialog" aria-labelledby="income-title"><div class="dialog-header"><h2 id="income-title">Add income</h2><button type="button" class="dialog-close" aria-label="Close dialog">×</button></div>
        <form id="income-form" class="stack-form"><label>Amount ($)<input name="amount" type="number" min="0.01" max="1000000" step="0.01" required></label><button type="submit" class="btn btn-primary">Save income</button></form></dialog>
      <dialog id="limits-dialog" aria-labelledby="limits-title"><div class="dialog-header"><h2 id="limits-title">Set category limits</h2><button type="button" class="dialog-close" aria-label="Close dialog">×</button></div>
        <form id="limits-form" class="stack-form"><p class="muted">Leave a category empty if you don't want to set a limit.</p><div class="form-grid">${categories.map(c => `<label>${c} ($)<input name="${c}" type="number" min="0" max="1000000" step="0.01" placeholder="Not set"></label>`).join('')}</div><button type="submit" class="btn btn-primary">Save limits</button></form></dialog>
      <dialog id="goal-dialog" aria-labelledby="goal-title"><div class="dialog-header"><h2 id="goal-title">New savings goal</h2><button type="button" class="dialog-close" aria-label="Close dialog">×</button></div>
        <form id="goal-form" class="stack-form"><label>Goal name<input name="name" maxlength="60" placeholder="What are you saving for?" required></label>
        <label>Target amount ($)<input name="target" type="number" min="0.01" max="1000000" step="0.01" required></label>
        <label id="goal-saved-label">Already saved ($) — optional<input name="saved" type="number" min="0" max="1000000" step="0.01" placeholder="Leave blank if none"></label><button type="submit" class="btn btn-primary">Save goal</button></form></dialog>
      <dialog id="contribute-dialog" aria-labelledby="contribute-title"><div class="dialog-header"><h2 id="contribute-title">Add savings</h2><button type="button" class="dialog-close" aria-label="Close dialog">×</button></div>
        <form id="contribute-form" class="stack-form"><label>Amount ($)<input name="amount" type="number" min="0.01" max="1000000" step="0.01" required></label><button type="submit" class="btn btn-primary">Save contribution</button></form></dialog>`;
    while (root.firstChild) document.body.append(root.firstChild);
    document.querySelectorAll('dialog').forEach(d => {
      d.querySelector('.dialog-close')?.addEventListener('click', () => d.close());
      d.addEventListener('click', e => { if (e.target === d) d.close(); });
    });
  }
  function bindDataForms() {
    const expense = el('expense-form');
    expense.elements.namedItem('date').value = today();
    expense.addEventListener('submit', e => {
      e.preventDefault();
      const fd = new FormData(expense), amount = num(fd.get('amount'));
      const description = String(fd.get('description') || '').trim();
      const date = String(fd.get('date') || '');
      const category = String(fd.get('category') || '');
      if (!(amount > 0) || !description || !date || !categories.includes(category)) return;
      const dialog = el('expense-dialog');
      const editId = dialog.dataset.editId;
      if (editId) {
        const existing = data.transactions.find(t => t.id === editId);
        if (!existing) { toast('Expense not found. Please try again.'); return; }
        Object.assign(existing, { date, description, category, amount });
      } else {
        data.transactions.push({ id: id(), date, description, category, amount, createdAt: Date.now() });
      }
      save();
      delete dialog.dataset.editId;
      expense.reset(); expense.elements.namedItem('date').value = today();
      dialog.close(); render(); toast(editId ? 'Expense updated' : 'Expense saved');
    });
    el('income-form').addEventListener('submit', e => {
      e.preventDefault();
      const amount = num(new FormData(e.currentTarget).get('amount'));
      if (!(amount > 0)) return;
      data.incomes.push({ id: id(), date: today(), amount });
      save(); e.currentTarget.reset(); el('income-dialog').close(); render(); toast('Income saved');
    });
    el('limits-form').addEventListener('submit', e => {
      e.preventDefault();
      const fd = new FormData(e.currentTarget), limits = {};
      for (const cat of categories) if (String(fd.get(cat) || '').trim() !== '') limits[cat] = num(fd.get(cat));
      data.limits = limits; save(); el('limits-dialog').close(); render(); toast('Limits saved');
    });
    el('goal-form').addEventListener('submit', e => {
      e.preventDefault();
      const fd = new FormData(e.currentTarget), name = String(fd.get('name') || '').trim(), target = num(fd.get('target'));
      if (!name || !(target > 0)) return;
      const dialog = el('goal-dialog');
      const editId = dialog.dataset.editId;
      if (editId) {
        const existing = data.goals.find(g => g.id === editId);
        if (!existing) { toast('Goal not found. Please try again.'); return; }
        existing.name = name;
        existing.target = target;
      } else {
        data.goals.push({ id: id(), name, target, saved: num(fd.get('saved')) });
      }
      save(); delete dialog.dataset.editId; e.currentTarget.reset();
      dialog.close(); render(); toast(editId ? 'Goal updated' : 'Goal saved');
    });
    el('contribute-form').addEventListener('submit', e => {
      e.preventDefault();
      const goal = data.goals.find(g => g.id === el('contribute-dialog').dataset.goalId);
      const amount = num(new FormData(e.currentTarget).get('amount'));
      if (!goal || !(amount > 0)) return;
      goal.saved += amount;
      save(); e.currentTarget.reset(); el('contribute-dialog').close(); render(); toast('Savings updated');
    });
    document.querySelectorAll('[data-modal]').forEach(button => button.addEventListener('click', () => {
      if (button.dataset.modal === 'limits-dialog') {
        const form = el('limits-form');
        categories.forEach(cat => { form.elements.namedItem(cat).value = has(data.limits[cat]) ? data.limits[cat] : ''; });
      }
      if (button.dataset.modal === 'expense-dialog') startAddExpense();
      else if (button.dataset.modal === 'goal-dialog') startAddGoal();
      else openDialog(button.dataset.modal);
    }));
    el('profile-form')?.addEventListener('submit', e => {
      e.preventDefault();
      const fd = new FormData(e.currentTarget);
      const name = String(fd.get('name') || '').trim();
      if (!name) return;
      data.profile.name = name;
      data.profile.income = String(fd.get('income') || '').trim() !== '' ? num(fd.get('income')) : null;
      data.profile.savings = String(fd.get('savings') || '').trim() !== '' ? num(fd.get('savings')) : null;
      save(); render(); toast('Profile updated');
    });
    el('logout-button')?.addEventListener('click', logout);
    el('reset-data')?.addEventListener('click', () => {
      if (!confirm('Clear all your financial records, income, budget limits, and goals? Your account will remain.')) return;
      data = newData(data.profile.name, data.profile.email); save(); render(); toast('Finance data cleared');
    });
  }
  function init() {
    const stored = authData();
    if (protectedPages.has(page) && !stored) {
      const target = page === 'budget' ? 'budget.html' : `${page}.html`;
      location.replace(`index.html?next=${encodeURIComponent(target)}`);
      return;
    }
    if (stored) { activeEmail = stored.email; data = stored.data; }
    if (protectedPages.has(page)) document.body.classList.remove('auth-pending');
    signInHeader(Boolean(stored));
    const menu = document.querySelector('.menu-toggle');
    menu?.addEventListener('click', () => {
      const nav = el('site-nav');
      const opened = nav.classList.toggle('open');
      menu.setAttribute('aria-expanded', String(opened));
    });
    el('signup-form')?.addEventListener('submit', signup);
    el('login-form')?.addEventListener('submit', login);
    if (data) { addDialogs(); bindDataForms(); render(); }
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
