/**
 * Manfera - Contrôleur Principal & Interface Utilisateur (SPA)
 * Version 3.0 - Support complet Clients, Mesures, Commandes, Factures,
 * Photos Tissus, Ouvriers/Couturiers, Dépenses/Fournitures et Exports CSV/PDF.
 * Avec Login, VALIDER/SUPPRIMER sur toutes les fiches, logo Manfera.
 */

const App = {
  currentView: 'dashboard',
  currentInvoiceData: null,
  currentPreviewFormat: 'a4',
  ordersDisplayMode: 'kanban',
  cashierTab: 'invoices',
  caisseFilter: 'ALL',
  currentCaisseBalance: 0,
  _isSavingBankTransfer: false,

  /* ==========================================================================
     AUTHENTIFICATION & GESTION DES UTILISATEURS
     ========================================================================== */

  ADMIN_ONLY_MSG: 'Accès réservé aux administrateurs. Veuillez contacter votre administrateur pour effectuer cette opération.',
  SUPER_ADMIN_ONLY_MSG: 'Accès réservé aux administrateurs : rôle Super Admin requis pour cette opération.',
  ELEMENTARY_PERMS: ['dashboard', 'clients', 'measurements', 'orders', 'invoices', 'pay_invoices', 'manage_invoices', 'caisse', 'bank_transfer', 'tailors'],
  SUPERIOR_PERMS: ['create_users'],
  ADMIN_BASE_PERMS: ['dashboard', 'clients', 'measurements', 'orders', 'invoices', 'pay_invoices', 'manage_invoices', 'caisse', 'bank_transfer', 'tailors', 'settings'],
  _sessionSecret: (() => {
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const buf = new Uint8Array(32);
      crypto.getRandomValues(buf);
      return Array.from(buf).map(b => b.toString(16).padStart(2, '0')).join('');
    }
    return (typeof crypto !== 'undefined' && crypto.randomUUID)
      ? crypto.randomUUID() + '-' + crypto.randomUUID()
      : ('sec_' + Math.random().toString(36).slice(2) + Date.now());
  })(),
  _activeSession: null,
  _loginAttempts: { count: 0, lockedUntil: 0 },
  MIN_PASSWORD_LENGTH: 8,
  PBKDF2_ITERATIONS: 100000,
  INACTIVITY_TIMEOUT_MS: 10 * 60 * 1000,
  _inactivityTimer: null,
  _inactivityCheckInterval: null,
  _inactivityBound: false,
  _navigationBound: false,
  _autoBackupBound: false,
  _lastActivityAt: 0,
  _lastTimerScheduleAt: 0,

  _esc(val) {
    return (typeof AppModels !== 'undefined' && AppModels.escapeHtml)
      ? AppModels.escapeHtml(val)
      : String(val ?? '').replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
  },

  _constantTimeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const len = Math.max(a.length, b.length);
    let diff = a.length ^ b.length;
    for (let i = 0; i < len; i++) {
      const ca = i < a.length ? a.charCodeAt(i) : 0;
      const cb = i < b.length ? b.charCodeAt(i) : 0;
      diff |= (ca ^ cb);
    }
    return diff === 0;
  },

  _generateSaltHex() {
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const buf = new Uint8Array(16);
      crypto.getRandomValues(buf);
      return Array.from(buf).map(b => b.toString(16).padStart(2, '0')).join('');
    }
    return (typeof crypto !== 'undefined' && crypto.randomUUID)
      ? crypto.randomUUID()
      : ('salt_' + Math.random().toString(36).slice(2) + Date.now());
  },

  async hashPassword(password, salt, iterations = this.PBKDF2_ITERATIONS) {
    const s = salt || this._generateSaltHex();
    if (typeof crypto !== 'undefined' && crypto.subtle && typeof crypto.subtle.importKey === 'function') {
      const enc = new TextEncoder();
      const keyMaterial = await crypto.subtle.importKey(
        'raw',
        enc.encode(String(password)),
        { name: 'PBKDF2' },
        false,
        ['deriveBits']
      );
      const bits = await crypto.subtle.deriveBits(
        {
          name: 'PBKDF2',
          salt: enc.encode(String(s)),
          iterations,
          hash: 'SHA-256'
        },
        keyMaterial,
        256
      );
      const rawHash = Array.from(new Uint8Array(bits)).map(b => b.toString(16).padStart(2, '0')).join('');
      const hash = `pbkdf2$${iterations}$${rawHash}`;
      return { hash, salt: s, algo: 'pbkdf2-sha256', iterations };
    }
    throw new Error('Web Crypto API (crypto.subtle) requise pour sécuriser les mots de passe.');
  },

  async _legacySha256Hash(password, salt) {
    const text = `${salt}:${password}`;
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      const enc = new TextEncoder().encode(text);
      const buf = await crypto.subtle.digest('SHA-256', enc);
      return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
    }
    return null;
  },

  async verifyPassword(password, user) {
    if (!user || typeof password !== 'string') return false;

    // 1. Format PBKDF2-SHA256 auto-descriptif (pbkdf2$<iterations>$<hex>) ou hashAlgo explicite
    if (user.passwordHash && user.passwordSalt && (String(user.passwordHash).startsWith('pbkdf2$') || user.hashAlgo === 'pbkdf2-sha256')) {
      let iters = Number(user.hashIterations) || this.PBKDF2_ITERATIONS;
      let expectedHash = user.passwordHash;
      if (String(user.passwordHash).startsWith('pbkdf2$')) {
        const parts = String(user.passwordHash).split('$');
        if (parts.length === 3) {
          iters = parseInt(parts[1], 10) || this.PBKDF2_ITERATIONS;
          const { hash } = await this.hashPassword(password, user.passwordSalt, iters);
          return this._constantTimeEqual(hash, expectedHash);
        }
      }
      const { hash } = await this.hashPassword(password, user.passwordSalt, iters);
      const rawComputed = hash.split('$').pop();
      return this._constantTimeEqual(rawComputed, expectedHash);
    }

    // 2. Migration transparente des anciens hash SHA-256 simples vers PBKDF2
    if (user.passwordHash && user.passwordSalt) {
      const legacyHash = await this._legacySha256Hash(password, user.passwordSalt);
      if (legacyHash && this._constantTimeEqual(legacyHash, user.passwordHash)) {
        const upgraded = await this.hashPassword(password);
        const users = this.getUsers();
        const idx = users.findIndex(u => u.id === user.id);
        if (idx >= 0) {
          users[idx].passwordHash = upgraded.hash;
          users[idx].passwordSalt = upgraded.salt;
          users[idx].hashAlgo = upgraded.algo;
          users[idx].hashIterations = upgraded.iterations;
          delete users[idx].password;
          this.saveUsers(users);
        }
        return true;
      }
      return false;
    }

    // 3. Migration transparente des anciens mots de passe en clair
    if (typeof user.password === 'string' && this._constantTimeEqual(user.password, password)) {
      const upgraded = await this.hashPassword(password);
      const users = this.getUsers();
      const idx = users.findIndex(u => u.id === user.id);
      if (idx >= 0) {
        users[idx].passwordHash = upgraded.hash;
        users[idx].passwordSalt = upgraded.salt;
        users[idx].hashAlgo = upgraded.algo;
        users[idx].hashIterations = upgraded.iterations;
        delete users[idx].password;
        this.saveUsers(users);
      }
      localStorage.removeItem('manfera_credentials');
      return true;
    }
    return false;
  },

  _signSession(userId, role) {
    const raw = `${userId}|${role}|${this._sessionSecret}`;
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < raw.length; i++) {
      const c = raw.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193);
      h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b);
    }
    h1 ^= h2 >>> 16;
    h2 ^= h1 >>> 13;
    return 'sig_' + (h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0');
  },

  isAdminRole(role) {
    return role === 'admin' || role === 'super_admin';
  },

  getUsers() {
    const stored = localStorage.getItem('ogo_users');
    if (stored) {
      try {
        const parsed = JSON.parse(stored);
        if (Array.isArray(parsed) && parsed.length > 0) {
          let users = parsed.map(u => ({
            ...u,
            active: u.active !== false
          }));
          if (!localStorage.getItem('manfera_superadmin_migrated') && !users.some(u => u.role === 'super_admin')) {
            const targetIdx = users.findIndex(u => u.id === 'u_admin') !== -1
              ? users.findIndex(u => u.id === 'u_admin')
              : users.findIndex(u => u.role === 'admin' && u.active !== false);
            if (targetIdx !== -1) {
              users[targetIdx] = {
                ...users[targetIdx],
                role: 'super_admin',
                permissions: [...this.ADMIN_BASE_PERMS, ...this.SUPERIOR_PERMS]
              };
              localStorage.setItem('ogo_users', JSON.stringify(users));
            }
            localStorage.setItem('manfera_superadmin_migrated', '1');
          }
          return users;
        }
      } catch(e) {}
    }
    // Migration depuis l'ancien format ou création du Super Admin par défaut
    let adminCreds = { username: 'admin', password: 'manfera2024' };
    const oldCreds = localStorage.getItem('manfera_credentials');
    if (oldCreds) {
      try { adminCreds = JSON.parse(oldCreds); } catch(e) {}
    }
    const defaultUsers = [{
      id: 'u_admin',
      username: adminCreds.username || 'admin',
      password: adminCreds.password || 'manfera2024',
      role: 'super_admin',
      active: true,
      permissions: [...this.ADMIN_BASE_PERMS, ...this.SUPERIOR_PERMS],
      createdAt: new Date().toISOString()
    }];
    localStorage.setItem('ogo_users', JSON.stringify(defaultUsers));
    localStorage.setItem('manfera_superadmin_migrated', '1');
    return defaultUsers;
  },

  saveUsers(users) {
    localStorage.setItem('manfera_superadmin_migrated', '1');
    localStorage.setItem('ogo_users', JSON.stringify(users));
  },

  getCredentials() {
    const current = this.getCurrentUser();
    if (current && this.isAdminRole(current.role)) {
      return { username: current.username };
    }
    const admin = this.getUsers().find(u => u.role === 'super_admin') || this.getUsers().find(u => u.role === 'admin');
    return { username: admin ? admin.username : 'admin' };
  },

  getCurrentUser() {
    if (this._activeSession) {
      const expectedSig = this._signSession(this._activeSession.id, this._activeSession.role);
      if (!this._constantTimeEqual(this._activeSession.sig, expectedSig)) {
        this._activeSession = null;
        return null;
      }
      const realUser = this.getUsers().find(u => u.id === this._activeSession.id);
      if (!realUser || realUser.active === false) {
        this._activeSession = null;
        return null;
      }
      return {
        id: realUser.id,
        username: realUser.username,
        role: realUser.role,
        active: realUser.active,
        permissions: realUser.permissions || []
      };
    }
    if (sessionStorage.getItem('manfera_logged_in') !== 'true') {
      return null;
    }
    const raw = sessionStorage.getItem('ogo_current_user');
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.id) {
          const realUser = this.getUsers().find(u => u.id === parsed.id);
          if (realUser && realUser.active !== false) {
            this._activeSession = {
              id: realUser.id,
              role: realUser.role,
              sig: this._signSession(realUser.id, realUser.role)
            };
            return {
              id: realUser.id,
              username: realUser.username,
              role: realUser.role,
              active: realUser.active,
              permissions: realUser.permissions || []
            };
          }
        }
      } catch(e) {}
    }
    return null;
  },

  verifyAdminSession() {
    const u = this.getCurrentUser();
    if (!u || u.active === false || !this.isAdminRole(u.role)) {
      return {
        allowed: false,
        username: u ? u.username : 'anonyme',
        role: u ? u.role : 'aucun',
        message: this.ADMIN_ONLY_MSG
      };
    }
    return { allowed: true, username: u.username, role: u.role };
  },

  verifySuperAdminSession() {
    const u = this.getCurrentUser();
    if (!u || u.active === false || u.role !== 'super_admin') {
      return {
        allowed: false,
        username: u ? u.username : 'anonyme',
        role: u ? u.role : 'aucun',
        message: this.SUPER_ADMIN_ONLY_MSG
      };
    }
    return { allowed: true, username: u.username, role: u.role };
  },

  isAdmin() {
    return this.verifyAdminSession().allowed;
  },

  isSuperAdmin() {
    return this.verifySuperAdminSession().allowed;
  },

  requireAdmin(operation = 'OPÉRATION', targetType = 'système', targetNumber = '-') {
    const check = this.verifyAdminSession();
    if (!check.allowed) {
      if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
        atelierDB.logAudit({
          username: check.username,
          role: check.role,
          operation,
          targetType,
          targetNumber,
          result: 'REFUSÉ',
          details: 'Action bloquée par le contrôle d\'accès'
        });
      }
      this.showRestrictedMessage();
      return false;
    }
    return true;
  },

  requireSuperAdmin(operation = 'OPÉRATION', targetType = 'système', targetNumber = '-') {
    const check = this.verifySuperAdminSession();
    if (!check.allowed) {
      if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
        atelierDB.logAudit({
          username: check.username,
          role: check.role,
          operation,
          targetType,
          targetNumber,
          result: 'REFUSÉ',
          details: 'Action réservée au Super Admin bloquée par le contrôle d\'accès'
        });
      }
      if (typeof this.showToast === 'function') {
        this.showToast(this.SUPER_ADMIN_ONLY_MSG, 'warning');
      } else {
        alert(this.SUPER_ADMIN_ONLY_MSG);
      }
      return false;
    }
    return true;
  },

  showRestrictedMessage() {
    if (typeof this.showToast === 'function') {
      this.showToast(this.ADMIN_ONLY_MSG, 'warning');
    } else {
      alert(this.ADMIN_ONLY_MSG);
    }
  },

  hasSuperiorPermission(perm) {
    const u = this.getCurrentUser();
    if (!u || u.active === false) return false;
    if (u.role === 'super_admin') return true;
    if (u.role === 'admin') {
      return Array.isArray(u.permissions) && u.permissions.includes(perm);
    }
    return false;
  },

  hasPermission(view) {
    const u = this.getCurrentUser();
    if (!u || u.active === false) return false;
    if (u.role === 'super_admin') return true;
    if (u.role === 'admin') {
      if (this.SUPERIOR_PERMS.includes(view)) {
        return Array.isArray(u.permissions) && u.permissions.includes(view);
      }
      return true;
    }
    if (view === 'settings' || this.SUPERIOR_PERMS.includes(view)) return false;
    return Array.isArray(u.permissions) && u.permissions.includes(view);
  },

  isLoggedIn() {
    return sessionStorage.getItem('manfera_logged_in') === 'true' && this.getCurrentUser() !== null;
  },

  toggleLoginPasswordVisibility(forceHidden = false) {
    const passInput = document.getElementById('login-password');
    const toggleBtn = document.getElementById('toggle-login-password');
    const eyeOpen = document.getElementById('login-password-eye-open');
    const eyeOff = document.getElementById('login-password-eye-off');
    if (!passInput) return;

    const show = forceHidden === true ? false : (passInput.type === 'password');
    passInput.type = show ? 'text' : 'password';

    if (eyeOpen && eyeOpen.style) {
      eyeOpen.style.display = show ? 'none' : 'block';
    }
    if (eyeOff && eyeOff.style) {
      eyeOff.style.display = show ? 'block' : 'none';
    }
    if (toggleBtn) {
      if (typeof toggleBtn.setAttribute === 'function') {
        toggleBtn.setAttribute('aria-pressed', show ? 'true' : 'false');
        toggleBtn.setAttribute('aria-label', show ? 'Masquer le mot de passe' : 'Afficher le mot de passe');
      }
      if (toggleBtn.style) {
        toggleBtn.style.color = show ? '#4f46e5' : '#64748b';
      }
    }
    return show;
  },

  async handleLogin(event) {
    event.preventDefault();
    const errEl = document.getElementById('login-error');
    const now = Date.now();
    if (this._loginAttempts.lockedUntil > now) {
      const waitSec = Math.ceil((this._loginAttempts.lockedUntil - now) / 1000);
      errEl.textContent = `Trop de tentatives échouées. Réessayez dans ${waitSec} s.`;
      errEl.style.display = 'block';
      return;
    }

    const username = document.getElementById('login-username').value.trim();
    const password = document.getElementById('login-password').value;
    const users = this.getUsers();
    const found = users.find(u => u.username === username);

    if (found && found.active === false) {
      errEl.textContent = 'Ce compte est désactivé. Contactez un administrateur.';
      errEl.style.display = 'block';
      document.getElementById('login-password').value = '';
      return;
    }

    let valid = false;
    try {
      valid = found ? await this.verifyPassword(password, found) : false;
    } catch (err) {
      console.error('Erreur vérification mot de passe:', err);
      errEl.textContent = err.message || 'Erreur lors de la vérification du mot de passe.';
      errEl.style.display = 'block';
      return;
    }

    if (found && valid) {
      this._loginAttempts = { count: 0, lockedUntil: 0 };
      this._activeSession = {
        id: found.id,
        role: found.role,
        sig: this._signSession(found.id, found.role)
      };
      sessionStorage.setItem('manfera_logged_in', 'true');
      sessionStorage.setItem('ogo_current_user', JSON.stringify({
        id: found.id,
        username: found.username,
        role: found.role,
        permissions: found.permissions || []
      }));
      if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
        atelierDB.logAudit({
          username: found.username,
          role: found.role,
          operation: 'CONNEXION',
          targetType: 'auth',
          targetNumber: found.username,
          result: 'SUCCÈS'
        });
      }
      document.getElementById('login-screen').style.display = 'none';
      document.getElementById('app-container').style.display = 'flex';
      errEl.style.display = 'none';
      this.toggleLoginPasswordVisibility(true);
      this.init();
    } else {
      this._loginAttempts.count += 1;
      if (this._loginAttempts.count >= 5) {
        this._loginAttempts.lockedUntil = Date.now() + 30000;
        this._loginAttempts.count = 0;
        errEl.textContent = 'Trop de tentatives échouées. Compte temporairement bloqué 30 s.';
      } else {
        errEl.textContent = 'Identifiants incorrects';
      }
      errEl.style.display = 'block';
      document.getElementById('login-password').value = '';
      if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
        atelierDB.logAudit({
          username: username || 'anonyme',
          role: '-',
          operation: 'CONNEXION',
          targetType: 'auth',
          targetNumber: username || '-',
          result: 'REFUSÉ',
          details: 'Identifiants invalides'
        });
      }
    }
  },

  async logout() {
    const confirmed = await this.confirmDialog('Voulez-vous vous déconnecter de Manfera ?', 'Déconnexion');
    if (confirmed) {
      this.stopInactivityMonitor();
      this._activeSession = null;
      sessionStorage.removeItem('manfera_logged_in');
      sessionStorage.removeItem('ogo_current_user');
      document.getElementById('app-container').style.display = 'none';
      document.getElementById('login-screen').style.display = 'flex';
      const userInput = document.getElementById('login-username');
      const passInput = document.getElementById('login-password');
      const errEl = document.getElementById('login-error');
      if (userInput) userInput.value = '';
      if (passInput) passInput.value = '';
      this.toggleLoginPasswordVisibility(true);
      if (errEl) errEl.style.display = 'none';
      if (userInput && typeof userInput.focus === 'function') setTimeout(() => userInput.focus(), 30);
    }
  },

  startInactivityMonitor() {
    this._lastActivityAt = Date.now();
    this._lastTimerScheduleAt = 0;

    if (!this._inactivityBound && typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      this._inactivityBound = true;
      const activityEvents = ['mousemove', 'mousedown', 'keydown', 'touchstart', 'scroll', 'wheel', 'click', 'input'];
      const onActivity = () => this.resetInactivityTimer();
      activityEvents.forEach(evt => {
        document.addEventListener(evt, onActivity, { passive: true, capture: true });
      });
      document.addEventListener('visibilitychange', () => {
        if (!document.hidden) this.checkInactivityTimeout();
      });
      if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
        window.addEventListener('focus', () => this.checkInactivityTimeout());
      }
    }

    this._scheduleInactivityCheck();

    if (this._inactivityCheckInterval && typeof clearInterval === 'function') {
      clearInterval(this._inactivityCheckInterval);
      this._inactivityCheckInterval = null;
    }
    if (typeof setInterval === 'function') {
      this._inactivityCheckInterval = setInterval(() => this.checkInactivityTimeout(), 15000);
    }
  },

  stopInactivityMonitor() {
    if (this._inactivityTimer) {
      clearTimeout(this._inactivityTimer);
      this._inactivityTimer = null;
    }
    if (this._inactivityCheckInterval && typeof clearInterval === 'function') {
      clearInterval(this._inactivityCheckInterval);
      this._inactivityCheckInterval = null;
    }
  },

  _scheduleInactivityCheck() {
    if (this._inactivityTimer) {
      clearTimeout(this._inactivityTimer);
      this._inactivityTimer = null;
    }
    if (!this.isLoggedIn()) return;
    const now = Date.now();
    this._lastTimerScheduleAt = now;
    const elapsed = Math.max(0, now - this._lastActivityAt);
    const remaining = Math.max(0, this.INACTIVITY_TIMEOUT_MS - elapsed);
    this._inactivityTimer = setTimeout(() => this.checkInactivityTimeout(), remaining + 50);
  },

  resetInactivityTimer() {
    if (!this.isLoggedIn()) return;
    const now = Date.now();
    if (this._lastActivityAt > 0 && now - this._lastActivityAt >= this.INACTIVITY_TIMEOUT_MS) {
      this.lockSessionByInactivity();
      return;
    }
    this._lastActivityAt = now;
    if (now - this._lastTimerScheduleAt >= 1000) {
      this._scheduleInactivityCheck();
    }
  },

  checkInactivityTimeout() {
    if (!this.isLoggedIn()) return;
    const elapsed = Date.now() - this._lastActivityAt;
    if (elapsed >= this.INACTIVITY_TIMEOUT_MS) {
      this.lockSessionByInactivity();
    } else {
      this._scheduleInactivityCheck();
    }
  },

  lockSessionByInactivity() {
    if (!this.isLoggedIn()) return;
    const user = this.getCurrentUser();
    this.stopInactivityMonitor();
    this._activeSession = null;
    sessionStorage.removeItem('manfera_logged_in');
    sessionStorage.removeItem('ogo_current_user');

    if (typeof atelierDB !== 'undefined' && atelierDB.logAudit && user) {
      atelierDB.logAudit({
        username: user.username,
        role: user.role,
        operation: 'VERROUILLAGE_INACTIVITE',
        targetType: 'auth',
        targetNumber: user.username,
        result: 'SUCCÈS',
        details: 'Session verrouillée automatiquement après 10 minutes d’inactivité'
      });
    }

    if (typeof document !== 'undefined' && typeof document.querySelectorAll === 'function') {
      document.querySelectorAll('.modal-overlay.active').forEach(m => m.classList.remove('active'));
    }

    const appContainer = document.getElementById('app-container');
    const loginScreen = document.getElementById('login-screen');
    if (appContainer) appContainer.style.display = 'none';
    if (loginScreen) loginScreen.style.display = 'flex';

    const userInput = document.getElementById('login-username');
    const passInput = document.getElementById('login-password');
    const errEl = document.getElementById('login-error');
    if (userInput) userInput.value = '';
    if (passInput) passInput.value = '';
    this.toggleLoginPasswordVisibility(true);
    if (errEl) {
      errEl.textContent = '🔒 Session verrouillée après 10 minutes d’inactivité. Veuillez vous reconnecter.';
      errEl.style.display = 'block';
    }
    if (userInput && typeof userInput.focus === 'function') setTimeout(() => userInput.focus(), 30);
  },

  bindAutoBackupListener() {
    if (this._autoBackupBound) return;
    if (typeof window === 'undefined' || !window.electronAPI || typeof window.electronAPI.onAutoBackupRequest !== 'function') {
      return;
    }
    this._autoBackupBound = true;
    window.electronAPI.onAutoBackupRequest(async ({ dateStr } = {}) => {
      try {
        if (typeof atelierDB === 'undefined') return;
        await atelierDB.isReady;
        const payload = {
          version: 2,
          exported_at: new Date().toISOString(),
          auto_backup: true,
          backup_date: dateStr || new Date().toISOString().split('T')[0],
          workshop_info: await atelierDB.getAllSettings(),
          clients: await atelierDB.getAll('clients'),
          measurements: await atelierDB.getAll('measurements'),
          orders: await atelierDB.getAll('orders'),
          invoices: await atelierDB.getAll('invoices'),
          tailors: await atelierDB.getAll('tailors'),
          expenses: await atelierDB.getAll('expenses')
        };
        const res = await window.electronAPI.saveAutoBackup({ dateStr, data: payload });
        if (res && res.ok) {
          const actor = this.getCurrentUser();
          if (atelierDB.logAudit) {
            await atelierDB.logAudit({
              username: actor ? actor.username : 'système',
              role: actor ? actor.role : 'system',
              operation: 'SAUVEGARDE_AUTO',
              targetType: 'system',
              targetNumber: res.fileName || 'backup',
              result: 'SUCCÈS',
              details: `Sauvegarde automatique quotidienne dans ${res.backupDir || 'AtelierPro-Backups'}`
            });
          }
          if (this.isLoggedIn() && typeof this.showToast === 'function') {
            this.showToast(`Sauvegarde automatique effectuée (${res.fileName})`, 'success');
          }
        }
      } catch (err) {
        console.error('Erreur sauvegarde automatique:', err);
      }
    });
    if (typeof window.electronAPI.notifyBackupRendererReady === 'function') {
      window.electronAPI.notifyBackupRendererReady();
    }
  },

  startApp() {
    this.bindAutoBackupListener();
    if (this.isLoggedIn()) {
      document.getElementById('login-screen').style.display = 'none';
      document.getElementById('app-container').style.display = 'flex';
      this.init();
    } else {
      document.getElementById('login-screen').style.display = 'flex';
      document.getElementById('app-container').style.display = 'none';
    }
  },

  async init() {
    console.log('Initialisation Manfera v3.0...');
    if (typeof atelierDB !== 'undefined' && atelierDB.setAuthGuard) {
      atelierDB.setAuthGuard((operation) => {
        if (operation === 'ENCAISSEMENT') {
          const u = this.getCurrentUser();
          if (u && u.active !== false && (this.isAdminRole(u.role) || this.hasPermission('pay_invoices'))) {
            return { allowed: true, username: u.username, role: u.role };
          }
          return {
            allowed: false,
            username: u ? u.username : 'anonyme',
            role: u ? u.role : 'aucun',
            message: 'Vous n’avez pas l’autorisation d’enregistrer un encaissement.'
          };
        }
        if (operation === 'VIREMENT_BANQUE') {
          const u = this.getCurrentUser();
          if (u && u.active !== false && (this.isAdminRole(u.role) || this.hasPermission('bank_transfer'))) {
            return { allowed: true, username: u.username, role: u.role };
          }
          return {
            allowed: false,
            username: u ? u.username : 'anonyme',
            role: u ? u.role : 'aucun',
            message: 'Vous n’avez pas l’autorisation d’effectuer un versement / virement à la banque.'
          };
        }
        if (operation === 'IMPORT_SAUVEGARDE' || operation === 'MODIFICATION_PARAMETRES_ATELIER') {
          return this.verifySuperAdminSession();
        }
        return this.verifyAdminSession();
      });
    }
    // Attacher les écouteurs de clics et initialiser les champs sans attendre la DB
    this.bindNavigation();
    this.bindDatesDefault();
    this.startInactivityMonitor();
    this.bindAutoBackupListener();

    try {
      await atelierDB.isReady;
      await this.syncLegacyCashMovementsIfNeeded();
      if (this.isAdmin()) {
        await this.loadWorkshopSettings();
        this.renderUsersList();
      }
      await this.renderCurrentView();
    } catch (err) {
      console.error('Erreur initialisation DB/Vue:', err);
    }

    this.loadGarmentCatalog();
    this.applyUserPermissions();
    console.log('Manfera prêt.');
  },

  loadGarmentCatalog() {
    const datalist = document.getElementById('garment-presets');
    if (!datalist) return;
    let customModels = [];
    try {
      customModels = JSON.parse(localStorage.getItem('ogo_garment_catalog') || '[]');
    } catch (e) {
      customModels = [];
    }
    const existing = new Set(Array.from(datalist.options).map(o => o.value.toLowerCase()));
    customModels.forEach(model => {
      if (model && !existing.has(model.toLowerCase())) {
        const opt = document.createElement('option');
        opt.value = model;
        datalist.appendChild(opt);
        existing.add(model.toLowerCase());
      }
    });
  },

  async addGarmentModelToCatalog() {
    const input = document.getElementById('order-garment-type');
    let modelName = input ? input.value.trim() : '';
    if (!modelName) {
      modelName = await this.promptDialog(
        'Nom du nouveau modèle / type de tenue à ajouter au catalogue :',
        'Nouveau Modèle de Tenue',
        'ex: Robe Sirène Bazin...'
      );
      if (!modelName) return;
      modelName = modelName.trim();
      if (input) input.value = modelName;
    }
    if (!modelName) return;

    let customModels = [];
    try {
      customModels = JSON.parse(localStorage.getItem('ogo_garment_catalog') || '[]');
    } catch (e) {
      customModels = [];
    }
    if (!customModels.some(m => m.toLowerCase() === modelName.toLowerCase())) {
      customModels.push(modelName);
      localStorage.setItem('ogo_garment_catalog', JSON.stringify(customModels));
      this.loadGarmentCatalog();
      this.showToast(`Modèle "${modelName}" ajouté au catalogue !`, 'success');
    } else {
      this.showToast(`Ce modèle est déjà dans le catalogue.`, 'info');
    }
  },

  // Configuration par défaut des dates (Aujourd'hui)
  bindDatesDefault() {
    const today = new Date().toISOString().split('T')[0];
    const inSevenDays = new Date(Date.now() + 7 * 86400000).toISOString().split('T')[0];

    const depInput = document.getElementById('order-deposit-date');
    const delInput = document.getElementById('order-delivery-date');
    const payDate = document.getElementById('payment-date');
    const expDate = document.getElementById('expense-date');
    const bankDate = document.getElementById('bank-transfer-date');

    if (depInput) depInput.value = today;
    if (delInput) delInput.value = inSevenDays;
    if (payDate) payDate.value = today;
    if (expDate) expDate.value = today;
    if (bankDate) bankDate.value = today;
  },

  // Navigation SPA
  bindNavigation() {
    if (this._navigationBound) return;
    this._navigationBound = true;
    const navItems = document.querySelectorAll('.nav-item, .mobile-nav-btn');
    navItems.forEach(btn => {
      btn.addEventListener('click', () => {
        const targetView = btn.getAttribute('data-view');
        if (targetView) {
          this.navigateTo(targetView);
        }
      });
    });
  },

  applyUserPermissions() {
    const user = this.getCurrentUser();
    if (!user) return;

    // Afficher l'utilisateur connecté dans la sidebar
    const badge = document.getElementById('current-user-badge');
    if (badge) {
      const roleText = user.role === 'super_admin' ? 'Super Admin' : (user.role === 'admin' ? 'Admin' : 'Utilisateur');
      const roleIcon = user.role === 'super_admin' ? '⭐' : (user.role === 'admin' ? '👑' : '👤');
      badge.textContent = `${roleIcon} ${user.username} (${roleText})`;
    }

    this.updateSettingsVisibility();

    // Masquer les onglets non autorisés
    document.querySelectorAll('.nav-item[data-view], .mobile-nav-btn[data-view]').forEach(btn => {
      const view = btn.getAttribute('data-view');
      btn.style.display = this.hasPermission(view) ? '' : 'none';
    });

    const bankBtn = document.getElementById('btn-caisse-bank-transfer');
    if (bankBtn) {
      bankBtn.style.display = (this.isAdmin() || this.hasPermission('bank_transfer')) ? 'inline-flex' : 'none';
    }

    // Si la vue actuelle n'est pas autorisée, rediriger vers la première vue autorisée
    if (!this.hasPermission(this.currentView)) {
      const views = ['dashboard', 'clients', 'measurements', 'orders', 'invoices', 'caisse', 'tailors'];
      const firstAllowed = views.find(v => this.hasPermission(v));
      if (firstAllowed) {
        this.navigateTo(firstAllowed);
      }
    }
  },

  promptDialog(label, title = 'Saisie', placeholder = '') {
    const modal = document.getElementById('modal-prompt-dialog');
    const titleEl = document.getElementById('prompt-dialog-title');
    const labelEl = document.getElementById('prompt-dialog-label');
    const inputEl = document.getElementById('prompt-dialog-input');
    const formEl = document.getElementById('prompt-dialog-form');
    const cancelBtn = document.getElementById('prompt-dialog-cancel');
    const closeBtn = document.getElementById('prompt-dialog-close');

    if (!modal || !inputEl || !formEl) {
      return Promise.resolve(null);
    }

    return new Promise((resolve) => {
      if (titleEl) titleEl.textContent = title;
      if (labelEl) labelEl.textContent = label;
      inputEl.value = '';
      inputEl.placeholder = placeholder || '';
      modal.classList.add('active');
      if (typeof inputEl.focus === 'function') setTimeout(() => inputEl.focus(), 30);

      const cleanup = (value) => {
        modal.classList.remove('active');
        formEl.onsubmit = null;
        if (cancelBtn) cancelBtn.onclick = null;
        if (closeBtn) closeBtn.onclick = null;
        resolve(value);
      };

      formEl.onsubmit = (e) => {
        e.preventDefault();
        cleanup(inputEl.value);
      };
      if (cancelBtn) cancelBtn.onclick = () => cleanup(null);
      if (closeBtn) closeBtn.onclick = () => cleanup(null);
    });
  },

  changeOwnPassword() {
    const user = this.getCurrentUser();
    if (!user) return;
    const badge = document.getElementById('own-pass-username-badge');
    const curEl = document.getElementById('own-pass-current');
    const newEl = document.getElementById('own-pass-new');
    const confEl = document.getElementById('own-pass-confirm');
    const errEl = document.getElementById('own-pass-error');

    if (badge) badge.textContent = user.username;
    if (curEl) curEl.value = '';
    if (newEl) newEl.value = '';
    if (confEl) confEl.value = '';
    if (errEl) {
      errEl.textContent = '';
      errEl.style.display = 'none';
    }
    this.openModal('modal-change-password');
    if (curEl && typeof curEl.focus === 'function') setTimeout(() => curEl.focus(), 30);
  },

  async submitOwnPasswordChange(event) {
    event.preventDefault();
    const user = this.getCurrentUser();
    if (!user) return;

    const oldPass = document.getElementById('own-pass-current').value;
    const newPass = document.getElementById('own-pass-new').value;
    const confirmPass = document.getElementById('own-pass-confirm').value;
    const errEl = document.getElementById('own-pass-error');
    const showErr = (msg) => {
      if (errEl) {
        errEl.textContent = msg;
        errEl.style.display = 'block';
      } else {
        this.showToast(msg, 'danger');
      }
    };

    try {
      const users = this.getUsers();
      const idx = users.findIndex(u => u.id === user.id);
      if (idx === -1 || !(await this.verifyPassword(oldPass, users[idx]))) {
        showErr('Mot de passe actuel incorrect.');
        document.getElementById('own-pass-current').value = '';
        return;
      }

      if (!newPass || newPass.trim().length < this.MIN_PASSWORD_LENGTH) {
        showErr(`Le nouveau mot de passe doit contenir au moins ${this.MIN_PASSWORD_LENGTH} caractères.`);
        return;
      }
      if (newPass !== confirmPass) {
        showErr('Les mots de passe ne correspondent pas.');
        return;
      }

      const { hash, salt, algo, iterations } = await this.hashPassword(newPass);
      users[idx].passwordHash = hash;
      users[idx].passwordSalt = salt;
      users[idx].hashAlgo = algo;
      users[idx].hashIterations = iterations;
      delete users[idx].password;
      this.saveUsers(users);
    } catch (err) {
      console.error('Erreur changement mot de passe:', err);
      showErr(err.message || 'Impossible de modifier le mot de passe.');
      return;
    }
    if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
      atelierDB.logAudit({
        username: user.username,
        role: user.role,
        operation: 'CHANGEMENT_MDP',
        targetType: 'users',
        targetNumber: user.username,
        result: 'SUCCÈS'
      });
    }
    document.getElementById('own-pass-current').value = '';
    document.getElementById('own-pass-new').value = '';
    document.getElementById('own-pass-confirm').value = '';
    this.closeModal('modal-change-password');
    this.showToast('Votre mot de passe a été modifié avec succès !', 'success');
  },

  toggleMobileSidebar() {
    const sidebar = document.querySelector('.sidebar');
    const backdrop = document.getElementById('sidebar-backdrop');
    if (sidebar) sidebar.classList.toggle('open');
    if (backdrop) backdrop.classList.toggle('open');
  },

  closeMobileSidebar() {
    const sidebar = document.querySelector('.sidebar');
    const backdrop = document.getElementById('sidebar-backdrop');
    if (sidebar) sidebar.classList.remove('open');
    if (backdrop) backdrop.classList.remove('open');
  },

  navigateTo(viewId) {
    this.closeMobileSidebar();
    if (!this.hasPermission(viewId)) {
      this.showToast('Accès refusé : vous n’avez pas les droits pour cette section.', 'danger');
      return;
    }
    this.currentView = viewId;

    // Mise à jour visuelle des boutons nav
    document.querySelectorAll('.nav-item, .mobile-nav-btn').forEach(btn => {
      if (btn.getAttribute('data-view') === viewId) {
        btn.classList.add('active');
      } else {
        btn.classList.remove('active');
      }
    });

    // Masquer toutes les vues
    document.querySelectorAll('.view-container').forEach(sec => {
      sec.style.display = 'none';
    });

    // Afficher la vue demandée
    const activeSection = document.getElementById(`view-${viewId}`);
    if (activeSection) {
      activeSection.style.display = 'block';
    }

    // Titre de page
    const titles = {
      dashboard: 'Tableau de bord',
      clients: 'Gestion des Clients',
      measurements: 'Carnet de Mesures & Mensurations',
      orders: 'Suivi des Commandes & Fabrication',
      invoices: 'Factures, Dépenses & Bénéfices (FCFA)',
      caisse: 'Caisse, Dépenses & Versements Bancaires',
      tailors: 'Équipe & Ouvriers de l’Atelier',
      settings: 'Paramètres & Sauvegardes'
    };
    const titleElem = document.getElementById('current-view-title');
    if (titleElem) {
      titleElem.textContent = titles[viewId] || 'AtelierPro';
    }

    this.renderCurrentView();
  },

  async renderCurrentView() {
    switch (this.currentView) {
      case 'dashboard':
        await this.renderDashboard();
        break;
      case 'clients':
        await this.renderClients();
        break;
      case 'measurements':
        await this.renderMeasurements();
        break;
      case 'orders':
        await this.renderOrders();
        break;
      case 'invoices':
        await this.renderInvoices();
        break;
      case 'caisse':
        await this.renderCaisse();
        break;
      case 'tailors':
        await this.renderTailors();
        break;
      case 'settings':
        await this.loadWorkshopSettings();
        break;
    }
  },

  // Toast Notification
  showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = 'toast';
    let icon = 'ℹ️';
    if (type === 'success') icon = '✅';
    if (type === 'danger') icon = '⚠️';

    const iconSpan = document.createElement('span');
    iconSpan.textContent = icon;
    const space = document.createTextNode(' ');
    const msgSpan = document.createElement('span');
    msgSpan.textContent = String(message ?? '');
    toast.appendChild(iconSpan);
    toast.appendChild(space);
    toast.appendChild(msgSpan);
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(16px)';
      toast.style.transition = 'all 0.3s ease';
      setTimeout(() => toast.remove(), 300);
    }, 3500);
  },

  // Modals helpers
  openModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) modal.classList.add('active');
  },

  closeModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) modal.classList.remove('active');
  },

  /* ==========================================================================
     MODULE 1 : TABLEAU DE BORD (DASHBOARD)
     ========================================================================== */
  async renderDashboard() {
    const invoices = await atelierDB.getAll('invoices');
    const orders = await atelierDB.getAll('orders');
    const clients = await atelierDB.getAll('clients');
    const tailors = await atelierDB.getAll('tailors');

    let totalRevenue = 0;
    let totalAdvances = 0;
    let totalDue = 0;

    invoices.forEach(inv => {
      totalRevenue += (inv.total_amount || 0);
      totalAdvances += (inv.advance_paid || 0);
      totalDue += (inv.balance_due || 0);
    });

    const activeOrders = orders.filter(o => o.status !== 'LIVRE');

    document.getElementById('kpi-total-revenue').textContent = AppModels.formatFCFA(totalRevenue);
    document.getElementById('kpi-total-advances').textContent = AppModels.formatFCFA(totalAdvances);
    document.getElementById('kpi-total-due').textContent = AppModels.formatFCFA(totalDue);
    document.getElementById('kpi-active-orders').textContent = activeOrders.length.toString();

    // Alertes de livraisons urgentes
    const urgentList = document.getElementById('dashboard-urgent-list');
    urgentList.innerHTML = '';
    const urgentCountBadge = document.getElementById('urgent-orders-count');

    const clientsMap = {};
    clients.forEach(c => clientsMap[c.id] = c);

    const tailorsMap = {};
    tailors.forEach(t => tailorsMap[t.id] = t);

    const urgentOrders = [];
    activeOrders.forEach(o => {
      const alert = AppModels.getDeliveryAlert(o.delivery_date);
      if (alert) {
        urgentOrders.push({ order: o, alert, client: clientsMap[o.client_id] });
      }
    });

    // Tri par urgence
    urgentOrders.sort((a, b) => b.alert.urgency - a.alert.urgency);
    urgentCountBadge.textContent = `${urgentOrders.length} à surveiller`;

    if (urgentOrders.length === 0) {
      urgentList.innerHTML = `
        <div style="color: #64748b; font-size: 13px; font-style: italic; padding: 6px 0;">
          Aucune livraison urgente pour le moment. Tout est dans les temps !
        </div>
      `;
    } else {
      urgentOrders.slice(0, 5).forEach(item => {
        const clientName = item.client ? item.client.full_name : 'Client inconnu';
        let alertBadgeClass = 'badge-warning';
        if (item.alert.type === 'danger' || item.alert.type === 'urgent') alertBadgeClass = 'badge-danger';

        const row = document.createElement('div');
        row.className = 'urgent-order-row';
        row.innerHTML = `
          <div>
            <strong>${this._esc(item.order.order_number)}</strong> - <strong>${this._esc(clientName)}</strong> : ${this._esc(item.order.garment_type)}
            <div style="font-size: 11px; color: #64748b;">Prévu pour le ${this._esc(AppModels.formatDate(item.order.delivery_date))}</div>
          </div>
          <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
            <span class="badge ${this._esc(alertBadgeClass)}">${this._esc(item.alert.label)}</span>
            <button type="button" class="btn btn-sm btn-secondary js-view-inv">Détails</button>
          </div>
        `;
        row.querySelector('.js-view-inv').addEventListener('click', () => this.viewInvoiceByOrderId(item.order.id));
        urgentList.appendChild(row);
      });
    }

    // Dernières commandes dans le tableau
    const tableBody = document.getElementById('dashboard-recent-orders-table');
    tableBody.innerHTML = '';
    const sortedOrders = [...orders].sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0)).slice(0, 5);

    const invMap = {};
    invoices.forEach(inv => invMap[inv.order_id] = inv);

    if (sortedOrders.length === 0) {
      tableBody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding: 20px; color: #64748b;">Aucune commande enregistrée.</td></tr>`;
      return;
    }

    sortedOrders.forEach(ord => {
      const client = clientsMap[ord.client_id] || { full_name: 'Inconnu', phone: '' };
      const tailor = tailorsMap[ord.tailor_id] || { full_name: 'Non assigné' };
      const inv = invMap[ord.id] || { total_amount: 0, advance_paid: 0, balance_due: 0, payment_status: 'NON_PAYE' };
      const statusDef = AppModels.ORDER_STATUSES[ord.status] || { label: ord.status, color: '' };
      const payDef = AppModels.PAYMENT_STATUSES[inv.payment_status] || { label: inv.payment_status, badgeClass: 'badge-warning' };

      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><strong>${this._esc(ord.order_number)}</strong></td>
        <td>
          <div style="font-weight: 600;">${this._esc(client.full_name)}</div>
          <div style="font-size: 12px; color: #64748b;">${this._esc(client.phone)}</div>
        </td>
        <td>${this._esc(ord.garment_type)}</td>
        <td><span style="font-size: 12px; font-weight: 600; color: #475569;">${this._esc(tailor.full_name)}</span></td>
        <td>${this._esc(AppModels.formatDate(ord.delivery_date))}</td>
        <td><span class="badge ${this._esc(statusDef.color)}">${this._esc(statusDef.label)}</span></td>
        <td><span class="badge ${this._esc(payDef.badgeClass)}">${this._esc(payDef.label)}</span></td>
        <td style="text-align: right;">
          <button type="button" class="btn btn-sm btn-secondary js-view-inv">Facture</button>
        </td>
      `;
      tr.querySelector('.js-view-inv').addEventListener('click', () => this.viewInvoiceByOrderId(ord.id));
      tableBody.appendChild(tr);
    });
  },

  /* ==========================================================================
     MODULE 2 : GESTION DES CLIENTS
     ========================================================================== */
  async renderClients() {
    const clients = await atelierDB.getAll('clients');
    const orders = await atelierDB.getAll('orders');
    const measurements = await atelierDB.getAll('measurements');

    const ordersCountMap = {};
    orders.forEach(o => {
      ordersCountMap[o.client_id] = (ordersCountMap[o.client_id] || 0) + 1;
    });

    const measureMap = {};
    measurements.forEach(m => {
      measureMap[m.client_id] = true;
    });

    const tbody = document.getElementById('clients-table-body');
    tbody.innerHTML = '';

    const filterText = (document.getElementById('clients-search-input')?.value || '').toLowerCase().trim();
    const filterGender = document.getElementById('clients-gender-filter')?.value || 'ALL';

    const filtered = clients.filter(c => {
      const matchText = (c.full_name || '').toLowerCase().includes(filterText) ||
                        (c.phone || '').includes(filterText) ||
                        (c.address || '').toLowerCase().includes(filterText);
      const matchGender = (filterGender === 'ALL') || (c.gender === filterGender);
      return matchText && matchGender;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 24px; color: #64748b;">Aucun client correspondant trouvé.</td></tr>`;
      return;
    }

    filtered.forEach(c => {
      const hasMeasures = measureMap[c.id];
      const countOrders = ordersCountMap[c.id] || 0;
      const cleanPhone = AppModels.formatPhoneForWhatsApp(c.phone);
      const safeTel = AppModels.sanitizeTelHref(c.phone);

      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>
          <div style="font-weight: 700; color: #0f172a;">${this._esc(c.full_name)}</div>
          <div style="font-size: 11px; color: #64748b;">Inscrit le ${this._esc(AppModels.formatDate(c.created_at))}</div>
        </td>
        <td>
          <div style="display: flex; align-items: center; gap: 8px;">
            <a href="tel:${this._esc(safeTel)}" style="color: var(--primary); text-decoration: none; font-weight: 600;">${this._esc(c.phone)}</a>
            <a href="https://wa.me/${this._esc(cleanPhone)}" target="_blank" rel="noopener noreferrer" title="Écrire sur WhatsApp" style="color: #25D366; font-size: 16px; text-decoration: none;">💬</a>
          </div>
        </td>
        <td>
          <span class="badge ${c.gender === 'HOMME' ? 'badge-info' : (c.gender === 'FEMME' ? 'badge-warning' : 'badge-success')}">
            ${this._esc(c.gender || 'Client')}
          </span>
        </td>
        <td>${this._esc(c.address || '-')}</td>
        <td>
          ${hasMeasures 
            ? `<span class="badge badge-success">✓ Enregistrées</span>` 
            : `<button type="button" class="btn btn-sm btn-secondary js-client-measures">+ Saisir</button>`}
        </td>
        <td><strong>${countOrders}</strong> commande${countOrders > 1 ? 's' : ''}</td>
        <td style="text-align: right;">
          <div style="display: flex; gap: 6px; justify-content: flex-end; flex-wrap: wrap;">
            <button type="button" class="btn btn-sm btn-secondary js-client-measures" title="Mensurations">📏 Mesures</button>
            <button type="button" class="btn btn-sm btn-primary js-client-new-order" title="Nouvelle Commande">+ Commande</button>
            <button type="button" class="btn btn-sm btn-secondary js-client-edit" title="Modifier">✏️ Modifier</button>
            <button type="button" class="btn btn-sm btn-danger js-client-delete" title="Supprimer">🗑️ Supprimer</button>
          </div>
        </td>
      `;
      tr.querySelectorAll('.js-client-measures').forEach(btn => btn.addEventListener('click', () => this.openClientMeasurements(c.id)));
      tr.querySelector('.js-client-new-order').addEventListener('click', () => this.openNewOrderForClient(c.id));
      tr.querySelector('.js-client-edit').addEventListener('click', () => this.editClient(c.id));
      tr.querySelector('.js-client-delete').addEventListener('click', () => this.deleteClientById(c.id));
      tbody.appendChild(tr);
    });
  },

  filterClients() {
    this.renderClients();
  },

  openNewClientModal() {
    if (!this.hasPermission('clients')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    document.getElementById('modal-client-title').textContent = 'Nouveau Client';
    document.getElementById('client-id').value = '';
    document.getElementById('client-full-name').value = '';
    document.getElementById('client-phone').value = '';
    document.getElementById('client-address').value = '';
    document.getElementById('client-notes').value = '';
    document.getElementById('client-gender').value = 'HOMME';
    document.getElementById('btn-delete-client').style.display = 'none';
    this.openModal('modal-client');
  },

  async editClient(clientId) {
    if (!this.hasPermission('clients')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const client = await atelierDB.getById('clients', clientId);
    if (!client) return;

    document.getElementById('modal-client-title').textContent = 'Modifier le Client';
    document.getElementById('client-id').value = client.id;
    document.getElementById('client-full-name').value = client.full_name || '';
    document.getElementById('client-phone').value = client.phone || '';
    document.getElementById('client-address').value = client.address || '';
    document.getElementById('client-notes').value = client.notes || '';
    document.getElementById('client-gender').value = client.gender || 'HOMME';
    document.getElementById('btn-delete-client').style.display = 'inline-flex';

    this.openModal('modal-client');
  },

  async deleteClientById(clientId) {
    if (!this.hasPermission('clients')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    if (!clientId) return;
    const client = await atelierDB.getById('clients', clientId);
    if (!client) return;
    if (!confirm(`Supprimer définitivement le client "${client.full_name}" ?\n\nSes mesures seront aussi supprimées. Les commandes resteront.`)) return;

    // Supprimer les mesures associées
    const mList = await atelierDB.getByIndex('measurements', 'client_id', clientId);
    for (const m of mList) await atelierDB.delete('measurements', m.id);

    await atelierDB.delete('clients', clientId);
    this.closeModal('modal-client');
    this.showToast(`Client "${client.full_name}" supprimé.`, 'info');
    await this.renderCurrentView();
  },

  async deleteCurrentClient() {
    const clientId = document.getElementById('client-id').value;
    await this.deleteClientById(clientId);
  },

  async saveClient(event) {
    event.preventDefault();
    if (!this.hasPermission('clients')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const id = document.getElementById('client-id').value || AppModels.generateId('cli');
    const fullName = document.getElementById('client-full-name').value.trim();
    const phone = document.getElementById('client-phone').value.trim();
    const gender = document.getElementById('client-gender').value;
    const address = document.getElementById('client-address').value.trim();
    const notes = document.getElementById('client-notes').value.trim();

    const existing = await atelierDB.getById('clients', id);
    const createdAt = existing ? existing.created_at : new Date().toISOString();

    const clientData = {
      id,
      full_name: fullName,
      phone,
      gender,
      address,
      notes,
      created_at: createdAt
    };

    await atelierDB.put('clients', clientData);
    this.closeModal('modal-client');
    this.showToast('Fiche client enregistrée avec succès !', 'success');
    await this.renderCurrentView();
  },

  /* ==========================================================================
     MODULE 3 : CARNET DE MESURES COMPLÈTES
     ========================================================================== */
  async renderMeasurements() {
    const clients = await atelierDB.getAll('clients');
    const select = document.getElementById('measurements-client-select');
    select.innerHTML = '';

    if (clients.length === 0) {
      select.innerHTML = '<option value="">Aucun client existant</option>';
      document.getElementById('measurements-display-card').innerHTML = `
        <div style="text-align: center; padding: 30px; color: #64748b;">
          Veuillez d'abord créer un client pour saisir des mesures.
        </div>
      `;
      return;
    }

    clients.forEach(c => {
      const opt = document.createElement('option');
      opt.value = c.id;
      opt.textContent = `${c.full_name} (${c.phone})`;
      select.appendChild(opt);
    });

    await this.loadClientMeasurementsForView();
  },

  async exportClientMeasurementsPDF(clientId) {
    if (!this.hasPermission('measurements')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const client = await atelierDB.getById('clients', clientId);
    const list = await atelierDB.getByIndex('measurements', 'client_id', clientId);
    const m = list.length > 0 ? list[0] : null;
    if (!client || !m) {
      this.showToast('Aucune mesure à exporter.', 'warning');
      return;
    }

    if (!window.jspdf || !window.jspdf.jsPDF) {
      window.print();
      return;
    }

    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(18);
    doc.setTextColor(30, 27, 75);
    doc.text('Manfera - FICHE DE MESURES', 105, 18, { align: 'center' });

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(11);
    doc.setTextColor(51, 65, 85);
    doc.text(`Client : ${client.full_name}`, 15, 32);
    doc.text(`Téléphone : ${client.phone || 'N/A'}`, 15, 38);
    doc.text(`Dernière mise à jour : ${AppModels.formatDate(m.updated_at, true)}`, 15, 44);
    doc.line(15, 48, 195, 48);

    const fields = [
      ['Tour de cou', m.neck],
      ['Carrure / Épaules', m.shoulders],
      ['Tour de poitrine', m.chest],
      ['Tour de taille', m.waist],
      ['Tour de bassin / Hanches', m.hips],
      ['Longueur manche', m.sleeve_length],
      ['Tour de bras', m.bicep],
      ['Tour de poignet', m.wrist],
      ['Longueur haut / Robe', m.top_length],
      ['Longueur pantalon / Jupe', m.pants_length],
      ['Tour de cuisse', m.thigh],
      ['Bas de pantalon', m.bottom_width],
      ['Hauteur taille-genou', m.knee_length]
    ];

    if (m.custom_measurements && m.custom_measurements.length > 0) {
      m.custom_measurements.forEach(cm => fields.push([cm.name, cm.value]));
    }

    let y = 56;
    doc.setFontSize(10);
    fields.forEach(([label, val]) => {
      if (val !== undefined && val !== null && val !== '') {
        doc.setFont('helvetica', 'bold');
        doc.text(`${label} :`, 15, y);
        doc.setFont('helvetica', 'normal');
        doc.text(`${val} cm`, 80, y);
        y += 8;
        if (y > 270) {
          doc.addPage();
          y = 20;
        }
      }
    });

    if (m.notes) {
      y += 4;
      doc.setFont('helvetica', 'bold');
      doc.text('Notes :', 15, y);
      y += 6;
      doc.setFont('helvetica', 'normal');
      const splitNotes = doc.splitTextToSize(m.notes, 180);
      doc.text(splitNotes, 15, y);
    }

    const safeName = (client.full_name || 'client').replace(/[^a-z0-9]/gi, '_');
    doc.save(`Mesures_${safeName}.pdf`);
    this.showToast('Fiche de mesures exportée en PDF !', 'success');
  },

  async loadClientMeasurementsForView() {
    const clientId = document.getElementById('measurements-client-select').value;
    const container = document.getElementById('measurements-display-card');
    if (!clientId) return;

    const client = await atelierDB.getById('clients', clientId);
    const list = await atelierDB.getByIndex('measurements', 'client_id', clientId);
    const m = list.length > 0 ? list[0] : null;

    if (!m) {
      container.innerHTML = `
        <div style="text-align: center; padding: 40px; color: #64748b;">
          <div style="font-size: 32px; margin-bottom: 10px;">📏</div>
          <h4 style="font-size: 16px; font-weight: 700; color: #0f172a;">Aucune mesure enregistrée pour ${this._esc(client ? client.full_name : 'ce client')}</h4>
          <p style="font-size: 13px; margin: 8px 0 16px;">Prenez les mesures du client pour commencer ses confections.</p>
          <button type="button" class="btn btn-primary js-open-measures">Prendre les mesures maintenant</button>
        </div>
      `;
      if (client) {
        container.querySelector('.js-open-measures').addEventListener('click', () => this.openClientMeasurements(client.id));
      }
      return;
    }

    let customRows = '';
    if (m.custom_measurements && m.custom_measurements.length > 0) {
      customRows = m.custom_measurements.map(cm => `
        <div style="background: #fff; border: 1px solid var(--border); padding: 8px 12px; border-radius: 6px;">
          <div style="font-size: 11px; color: #64748b;">${this._esc(cm.name)}</div>
          <div style="font-size: 15px; font-weight: 700; color: #1e1b4b;">${this._esc(cm.value)} cm</div>
        </div>
      `).join('');
    }

    container.innerHTML = `
      <div class="measurements-card-header">
        <div>
          <h3 style="font-size: 18px; font-weight: 800; color: #1e1b4b;">Fiche de Mesures : ${this._esc(client ? client.full_name : 'Client')}</h3>
          <div style="font-size: 12px; color: #64748b;">Dernière prise : ${this._esc(AppModels.formatDate(m.updated_at, true))}</div>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap;">
          <button type="button" class="btn btn-secondary js-export-measures-pdf">📄 Exporter PDF</button>
          <button type="button" class="btn btn-primary js-open-measures">Modifier les Mesures</button>
        </div>
      </div>

      <!-- Grille Haut -->
      <div style="margin-bottom: 24px;">
        <h4 style="font-size: 14px; font-weight: 700; color: var(--primary); text-transform: uppercase; margin-bottom: 12px;">👕 Haut du Corps</h4>
        <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 10px;">
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Tour de cou</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.neck ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Carrure / Épaules</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.shoulders ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Tour de poitrine</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.chest ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Tour de taille</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.waist ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Longueur taille</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.waist_length ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Longueur manche</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.sleeve_length ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Tour de bras (biceps)</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.bicep ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Tour de poignet</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.wrist ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Longueur haut / boubou</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.top_length ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
        </div>
      </div>

      <!-- Grille Bas -->
      <div style="margin-bottom: 24px;">
        <h4 style="font-size: 14px; font-weight: 700; color: var(--primary); text-transform: uppercase; margin-bottom: 12px;">👖 Bas du Corps</h4>
        <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 10px;">
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Tour de bassin / hanches</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.hips ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Longueur pantalon / jupe</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.bottom_length ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Tour de cuisse</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.thigh ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Tour de genou</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.knee ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Tour de bas / cheville</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.ankle ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
          <div class="card" style="padding: 10px 14px;">
            <div style="font-size: 11px; color: #64748b;">Entrejambe</div>
            <div style="font-size: 18px; font-weight: 800; color: #1e1b4b;">${this._esc(m.inseam ?? '-')} <span style="font-size: 12px;">cm</span></div>
          </div>
        </div>
      </div>

      ${customRows ? `
        <div style="margin-bottom: 24px;">
          <h4 style="font-size: 14px; font-weight: 700; color: var(--accent); text-transform: uppercase; margin-bottom: 12px;">✨ Mesures Spécifiques</h4>
          <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 10px;">
            ${customRows}
          </div>
        </div>
      ` : ''}

      ${m.notes ? `
        <div style="background: #f8fafc; border: 1px solid var(--border); padding: 12px 16px; border-radius: 8px;">
          <strong style="font-size: 13px; color: #334155;">Remarques atelier :</strong>
          <p style="margin: 4px 0 0; font-size: 13px; color: #475569;">${this._esc(m.notes)}</p>
        </div>
      ` : ''}
    `;
    if (client) {
      container.querySelector('.js-export-measures-pdf').addEventListener('click', () => this.exportClientMeasurementsPDF(client.id));
      container.querySelector('.js-open-measures').addEventListener('click', () => this.openClientMeasurements(client.id));
    }
  },

  async openClientMeasurements(clientId) {
    if (!this.hasPermission('measurements')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const client = await atelierDB.getById('clients', clientId);
    if (!client) return;

    document.getElementById('measurements-client-id').value = client.id;
    document.getElementById('measurements-client-name-badge').textContent = client.full_name;

    const list = await atelierDB.getByIndex('measurements', 'client_id', clientId);
    const m = list.length > 0 ? list[0] : {};

    // Afficher bouton Supprimer dans le modal mesures
    const delBtn = document.getElementById('btn-delete-measurements');
    if (delBtn) delBtn.style.display = 'inline-flex';

    const fields = [
      'neck', 'shoulders', 'chest', 'waist', 'waist-length', 'sleeve-length',
      'bicep', 'wrist', 'top-length', 'hips', 'bottom-length', 'thigh',
      'knee', 'ankle', 'inseam'
    ];

    fields.forEach(f => {
      const prop = f.replace('-', '_');
      const elem = document.getElementById(`m-${f}`);
      if (elem) elem.value = m[prop] !== undefined ? m[prop] : '';
    });

    document.getElementById('m-notes').value = m.notes || '';

    const container = document.getElementById('custom-measures-container');
    container.innerHTML = '';
    if (m.custom_measurements && m.custom_measurements.length > 0) {
      m.custom_measurements.forEach(cm => {
        this.addCustomMeasureRow(cm.name, cm.value);
      });
    }

    this.openModal('modal-measurements');
  },

  async deleteCurrentMeasurements() {
    if (!this.hasPermission('measurements')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const clientId = document.getElementById('measurements-client-id').value;
    if (!clientId) return;
    const client = await atelierDB.getById('clients', clientId);
    const list = await atelierDB.getByIndex('measurements', 'client_id', clientId);
    if (list.length === 0) {
      if (!confirm('Effacer les mesures saisies dans ce formulaire ?')) return;
      document.getElementById('measurements-form').reset();
      document.getElementById('measurements-client-id').value = clientId;
      document.getElementById('custom-measures-container').innerHTML = '';
      this.showToast('Formulaire de mesures effacé.', 'info');
      return;
    }
    if (!confirm(`Supprimer toutes les mesures de "${client ? client.full_name : 'ce client'}" ?`)) return;

    for (const m of list) await atelierDB.delete('measurements', m.id);

    this.closeModal('modal-measurements');
    this.showToast('Mesures supprimées.', 'info');
    if (this.currentView === 'measurements') await this.renderCurrentView();
  },

  openMeasurementsModal() {
    const sel = document.getElementById('measurements-client-select');
    if (sel && sel.value) {
      this.openClientMeasurements(sel.value);
    } else {
      this.showToast('Veuillez d’abord sélectionner un client.', 'warning');
    }
  },

  addCustomMeasureRow(name = '', value = '') {
    const container = document.getElementById('custom-measures-container');
    const row = document.createElement('div');
    row.className = 'custom-measure-row';
    row.style.cssText = 'display: flex; gap: 8px; align-items: center;';

    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.className = 'form-control';
    nameInput.placeholder = 'Nom de la mesure (ex: Décolleté)';
    nameInput.style.flex = '2';
    nameInput.value = name || '';

    const valInput = document.createElement('input');
    valInput.type = 'text';
    valInput.className = 'form-control';
    valInput.placeholder = 'Valeur';
    valInput.style.flex = '1';
    valInput.value = value || '';

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'btn btn-sm btn-secondary';
    removeBtn.style.color = 'var(--danger)';
    removeBtn.textContent = '✕';
    removeBtn.addEventListener('click', () => row.remove());

    row.appendChild(nameInput);
    row.appendChild(valInput);
    row.appendChild(removeBtn);
    container.appendChild(row);
  },

  async saveMeasurements(event) {
    event.preventDefault();
    if (!this.hasPermission('measurements')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const clientId = document.getElementById('measurements-client-id').value;
    if (!clientId) return;

    const list = await atelierDB.getByIndex('measurements', 'client_id', clientId);
    const existing = list.length > 0 ? list[0] : null;
    const id = existing ? existing.id : AppModels.generateId('mea');

    const getVal = (elemId) => {
      const el = document.getElementById(elemId);
      return el && el.value ? parseFloat(el.value) : null;
    };

    const customList = [];
    document.querySelectorAll('.custom-measure-row').forEach(row => {
      const inputs = row.querySelectorAll('input');
      const cName = inputs[0]?.value.trim();
      const cVal = inputs[1]?.value.trim();
      if (cName && cVal) {
        customList.push({ name: cName, value: cVal });
      }
    });

    const measureData = {
      id,
      client_id: clientId,
      updated_at: new Date().toISOString(),
      neck: getVal('m-neck'),
      shoulders: getVal('m-shoulders'),
      chest: getVal('m-chest'),
      waist: getVal('m-waist'),
      waist_length: getVal('m-waist-length'),
      sleeve_length: getVal('m-sleeve-length'),
      bicep: getVal('m-bicep'),
      wrist: getVal('m-wrist'),
      top_length: getVal('m-top-length'),
      hips: getVal('m-hips'),
      bottom_length: getVal('m-bottom-length'),
      thigh: getVal('m-thigh'),
      knee: getVal('m-knee'),
      ankle: getVal('m-ankle'),
      inseam: getVal('m-inseam'),
      custom_measurements: customList,
      notes: document.getElementById('m-notes').value.trim()
    };

    await atelierDB.put('measurements', measureData);
    this.closeModal('modal-measurements');
    this.showToast('Mesures enregistrées avec succès !', 'success');

    if (this.currentView === 'measurements') {
      const sel = document.getElementById('measurements-client-select');
      if (sel) sel.value = clientId;
      await this.loadClientMeasurementsForView();
    }
  },

  /* ==========================================================================
     MODULE 4 : SUIVI DES COMMANDES (LISTE & KANBAN)
     ========================================================================== */
  async renderOrders() {
    const orders = await atelierDB.getAll('orders');
    const clients = await atelierDB.getAll('clients');
    const invoices = await atelierDB.getAll('invoices');
    const tailors = await atelierDB.getAll('tailors');

    const clientsMap = {};
    clients.forEach(c => clientsMap[c.id] = c);

    const invMap = {};
    invoices.forEach(inv => invMap[inv.order_id] = inv);

    const tailorsMap = {};
    tailors.forEach(t => tailorsMap[t.id] = t);

    const searchText = (document.getElementById('orders-search-input')?.value || '').toLowerCase().trim();

    const filtered = orders.filter(o => {
      const client = clientsMap[o.client_id] || { full_name: '' };
      return (o.order_number || '').toLowerCase().includes(searchText) ||
             (o.garment_type || '').toLowerCase().includes(searchText) ||
             (client.full_name || '').toLowerCase().includes(searchText);
    });

    if (this.ordersDisplayMode === 'kanban') {
      this.renderOrdersKanban(filtered, clientsMap, invMap, tailorsMap);
    } else {
      this.renderOrdersTable(filtered, clientsMap, invMap, tailorsMap);
    }
  },

  setOrdersDisplayMode(mode) {
    this.ordersDisplayMode = mode;
    const kanbanBtn = document.getElementById('btn-toggle-orders-kanban');
    const tableBtn = document.getElementById('btn-toggle-orders-table');
    const kanbanView = document.getElementById('orders-kanban-view');
    const tableView = document.getElementById('orders-table-view');

    if (mode === 'kanban') {
      kanbanBtn.classList.add('active');
      tableBtn.classList.remove('active');
      kanbanView.style.display = 'grid';
      tableView.style.display = 'none';
    } else {
      kanbanBtn.classList.remove('active');
      tableBtn.classList.add('active');
      kanbanView.style.display = 'none';
      tableView.style.display = 'block';
    }

    this.renderOrders();
  },

  renderOrdersKanban(orders, clientsMap, invMap, tailorsMap) {
    const container = document.getElementById('orders-kanban-view');
    container.innerHTML = '';

    const statuses = [
      { key: 'EN_ATTENTE', label: 'En attente', color: '#D97706' },
      { key: 'EN_COURS', label: 'Coupe & Montage', color: '#2563EB' },
      { key: 'ESSAYAGE', label: 'Essayage', color: '#7C3AED' },
      { key: 'PRET', label: 'Prêt pour retrait', color: '#059669' },
      { key: 'LIVRE', label: 'Livré & Clôturé', color: '#64748B' }
    ];

    statuses.forEach(statusDef => {
      const colOrders = orders.filter(o => o.status === statusDef.key);

      const col = document.createElement('div');
      col.className = 'kanban-col';
      col.innerHTML = `
        <div class="kanban-col-header">
          <div class="kanban-col-title" style="color: ${statusDef.color};">
            <span style="width: 10px; height: 10px; border-radius: 50%; background: ${statusDef.color};"></span>
            ${statusDef.label}
          </div>
          <span class="badge" style="background: rgba(0,0,0,0.06); font-weight: 700;">${colOrders.length}</span>
        </div>
        <div class="kanban-cards-wrapper" style="flex: 1; display: flex; flex-direction: column; gap: 8px;">
          ${colOrders.length === 0 ? '<div style="font-size: 12px; color: #94a3b8; text-align: center; margin-top: 20px;">Vide</div>' : ''}
        </div>
      `;

      const cardsWrapper = col.querySelector('.kanban-cards-wrapper');

      colOrders.forEach(ord => {
        const client = clientsMap[ord.client_id] || { full_name: 'Client inconnu' };
        const tailor = tailorsMap[ord.tailor_id];
        const inv = invMap[ord.id] || { total_amount: 0, advance_paid: 0, balance_due: 0 };
        const alert = AppModels.getDeliveryAlert(ord.delivery_date, ord.status === 'LIVRE');
        const isAdm = this.isAdmin();

        const card = document.createElement('div');
        card.className = 'kanban-card';
        card.innerHTML = `
          <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 6px;">
            <strong style="font-size: 13px; color: var(--primary);">${this._esc(ord.order_number)}</strong>
            <span style="font-size: 11px; font-weight: 700; color: ${inv.balance_due <= 0 ? 'var(--success)' : 'var(--danger)'};">
              ${inv.balance_due <= 0 ? 'Soldé' : this._esc(AppModels.formatFCFA(inv.balance_due))}
            </span>
          </div>

          <div style="font-weight: 700; font-size: 14px; margin-bottom: 2px;">${this._esc(client.full_name)}</div>
          <div style="font-size: 13px; color: #475569; margin-bottom: 6px;">
            ${this._esc(ord.garment_type)}
            ${Array.isArray(ord.items) && ord.items.length > 1 ? `<span class="badge badge-info" style="font-size: 10px; margin-left: 4px;">${ord.items.length} modèles</span>` : ''}
          </div>

          ${tailor ? `<div style="font-size: 11px; color: #2563eb; font-weight: 600; margin-bottom: 6px;">✂️ ${this._esc(tailor.full_name)}</div>` : ''}

          ${alert ? `<div style="margin-bottom: 8px;"><span class="badge ${alert.type === 'danger' ? 'badge-danger' : 'badge-warning'}">${this._esc(alert.label)}</span></div>` : ''}

          <div style="display: flex; justify-content: space-between; align-items: center; border-top: 1px solid #f1f5f9; padding-top: 6px; font-size: 11px; color: #64748b; flex-wrap: wrap; gap: 4px;">
            <span>Livraison : ${this._esc(AppModels.formatDate(ord.delivery_date))}</span>
            <div style="display: flex; gap: 4px; flex-wrap: wrap;">
              <button type="button" class="btn btn-sm btn-secondary js-ord-edit ${isAdm ? '' : 'btn-admin-locked'}" style="padding: 3px 7px;" title="${this._esc(isAdm ? 'Modifier' : this.ADMIN_ONLY_MSG)}">✏️ Modifier</button>
              <button type="button" class="btn btn-sm btn-secondary js-ord-inv" style="padding: 3px 7px;" title="Facture">🧾 Facture</button>
              <button type="button" class="btn btn-sm btn-secondary js-ord-adv ${isAdm ? '' : 'btn-admin-locked'}" style="padding: 3px 7px;" title="${this._esc(isAdm ? 'Avancer Statut' : this.ADMIN_ONLY_MSG)}">➡️ Avancer</button>
            </div>
          </div>
        `;
        card.querySelector('.js-ord-edit').addEventListener('click', () => this.editOrder(ord.id));
        card.querySelector('.js-ord-inv').addEventListener('click', () => this.viewInvoiceByOrderId(ord.id));
        card.querySelector('.js-ord-adv').addEventListener('click', () => this.advanceOrderStatus(ord.id));
        cardsWrapper.appendChild(card);
      });

      container.appendChild(col);
    });
  },

  renderOrdersTable(orders, clientsMap, invMap, tailorsMap) {
    const tbody = document.getElementById('orders-table-body');
    tbody.innerHTML = '';

    if (orders.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9" style="text-align:center; padding: 20px; color: #64748b;">Aucune commande trouvée.</td></tr>`;
      return;
    }

    const isAdm = this.isAdmin();
    orders.forEach(ord => {
      const client = clientsMap[ord.client_id] || { full_name: 'Inconnu' };
      const tailor = tailorsMap[ord.tailor_id] || { full_name: '-' };
      const statusDef = AppModels.ORDER_STATUSES[ord.status] || { label: ord.status, color: '' };

      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><strong>${this._esc(ord.order_number)}</strong></td>
        <td><strong>${this._esc(client.full_name)}</strong></td>
        <td>
          ${this._esc(ord.garment_type)}
          ${Array.isArray(ord.items) && ord.items.length > 1 ? `<span class="badge badge-info" style="font-size: 10px; margin-left: 4px;">${ord.items.length} modèles</span>` : ''}
        </td>
        <td><span style="font-size: 12px; font-weight: 600;">${this._esc(tailor.full_name)}</span></td>
        <td style="max-width: 200px; font-size: 12px; color: #64748b;">${this._esc(ord.description || '-')}</td>
        <td>${this._esc(AppModels.formatDate(ord.deposit_date))}</td>
        <td>${this._esc(AppModels.formatDate(ord.delivery_date))}</td>
        <td><span class="badge ${this._esc(statusDef.color)}">${this._esc(statusDef.label)}</span></td>
        <td style="text-align: right;">
          <div style="display: flex; gap: 6px; justify-content: flex-end; flex-wrap: wrap;">
            <button type="button" class="btn btn-sm btn-secondary js-ord-edit ${isAdm ? '' : 'btn-admin-locked'}" title="${this._esc(isAdm ? 'Modifier' : this.ADMIN_ONLY_MSG)}">✏️ Modifier</button>
            <button type="button" class="btn btn-sm btn-secondary js-ord-inv">Facture</button>
            <button type="button" class="btn btn-sm btn-primary js-ord-adv ${isAdm ? '' : 'btn-admin-locked'}" title="${this._esc(isAdm ? 'Avancer' : this.ADMIN_ONLY_MSG)}">Avancer</button>
          </div>
        </td>
      `;
      tr.querySelector('.js-ord-edit').addEventListener('click', () => this.editOrder(ord.id));
      tr.querySelector('.js-ord-inv').addEventListener('click', () => this.viewInvoiceByOrderId(ord.id));
      tr.querySelector('.js-ord-adv').addEventListener('click', () => this.advanceOrderStatus(ord.id));
      tbody.appendChild(tr);
    });
  },

  filterOrders() {
    this.renderOrders();
  },

  async advanceOrderStatus(orderId) {
    if (!this.requireAdmin('MODIFICATION_STATUT_COMMANDE', 'orders', orderId)) return;
    const order = await atelierDB.getById('orders', orderId);
    if (!order) return;

    const flow = ['EN_ATTENTE', 'EN_COURS', 'ESSAYAGE', 'PRET', 'LIVRE'];
    const curIdx = flow.indexOf(order.status);
    if (curIdx < flow.length - 1) {
      order.status = flow[curIdx + 1];
      await atelierDB.put('orders', order);
      const nextDef = AppModels.ORDER_STATUSES[order.status];
      this.showToast(`Statut commande mis à jour : ${nextDef.label}`, 'success');
      await this.renderOrders();
    } else {
      this.showToast('Cette commande est déjà livrée et clôturée.', 'info');
    }
  },

  async openNewOrderModal(defaultClientId = null) {
    if (!this.hasPermission('orders')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const clients = await atelierDB.getAll('clients');
    if (clients.length === 0) {
      this.showToast('Veuillez d’abord créer au moins un client.', 'warning');
      this.openNewClientModal();
      return;
    }

    const select = document.getElementById('order-client-id');
    select.innerHTML = '';
    clients.forEach(c => {
      const opt = document.createElement('option');
      opt.value = c.id;
      opt.textContent = `${c.full_name} (${c.phone})`;
      select.appendChild(opt);
    });

    if (defaultClientId) {
      select.value = defaultClientId;
    }

    // Chargement des ouvriers
    const tailors = await atelierDB.getAll('tailors');
    const tailorSelect = document.getElementById('order-tailor-id');
    tailorSelect.innerHTML = '<option value="">-- Aucun ouvrier assigné --</option>';
    tailors.forEach(t => {
      const opt = document.createElement('option');
      opt.value = t.id;
      opt.textContent = `${t.full_name} (${t.specialty || 'Couturier'})`;
      tailorSelect.appendChild(opt);
    });

    document.getElementById('modal-order-title').textContent = 'Nouvelle Commande & Facture';
    document.getElementById('order-id').value = '';
    document.getElementById('order-garment-type').value = '';
    document.getElementById('order-description').value = '';
    const primQtyEl = document.getElementById('order-primary-item-qty');
    if (primQtyEl) primQtyEl.value = '1';
    const primPriceEl = document.getElementById('order-primary-item-price');
    if (primPriceEl) primPriceEl.value = '';
    this.clearOrderExtraItems();
    document.getElementById('order-supplies-cost').value = '';
    document.getElementById('order-status').value = 'EN_ATTENTE';
    document.getElementById('order-total-amount').value = '';
    document.getElementById('order-advance-paid').value = '';
    this.removeOrderPhoto();
    this.updateOrderFinancialPreview();
    this.bindDatesDefault();
    const delBtnOrd = document.getElementById('btn-delete-order');
    if (delBtnOrd) delBtnOrd.style.display = 'inline-flex';

    this.openModal('modal-order');
  },

  clearOrderExtraItems() {
    const container = document.getElementById('order-extra-items-container');
    if (container) container.innerHTML = '';
  },

  _refreshOrderItemNumbers() {
    const rows = document.querySelectorAll('#order-extra-items-container .order-extra-item-row');
    rows.forEach((row, idx) => {
      const title = row.querySelector('.order-item-title');
      if (title) title.textContent = `Modèle ${idx + 2}`;
    });
  },

  addOrderItemRow(item = {}) {
    const container = document.getElementById('order-extra-items-container');
    if (!container || typeof document.createElement !== 'function') return;

    const index = container.querySelectorAll('.order-extra-item-row').length + 2;
    const row = document.createElement('div');
    row.className = 'order-extra-item-row';
    row.style.cssText = 'background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px;';

    row.innerHTML = `
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
        <span class="order-item-title" style="font-size: 12px; font-weight: 700; color: #475569;">Modèle ${index}</span>
        <button type="button" class="btn btn-sm btn-secondary js-remove-order-item" style="color: var(--danger); padding: 2px 8px; font-size: 11px;">✕ Retirer</button>
      </div>
      <div class="form-grid">
        <div class="form-group">
          <label>Type de Tenue / Modèle *</label>
          <input type="text" list="garment-presets" class="form-control order-item-garment" placeholder="ex: Robe Sirène, Chemise..." required>
        </div>
        <div class="form-group">
          <label>Quantité</label>
          <input type="number" class="form-control order-item-qty" value="1" min="1" step="1">
        </div>
        <div class="form-group">
          <label>Prix Confection (FCFA) <span style="font-weight:400; color:#64748b;">(optionnel)</span></label>
          <input type="number" class="form-control order-item-price" placeholder="ex: 20000" min="0" step="1">
        </div>
      </div>
      <div class="form-group" style="margin-bottom: 0;">
        <label>Description du Modèle, Tissu &amp; Finitions</label>
        <textarea class="form-control order-item-description" rows="2" placeholder="ex: Tissu pagne wax 3m, finitions..."></textarea>
      </div>
    `;

    const gInput = row.querySelector('.order-item-garment');
    const qInput = row.querySelector('.order-item-qty');
    const pInput = row.querySelector('.order-item-price');
    const dInput = row.querySelector('.order-item-description');
    const removeBtn = row.querySelector('.js-remove-order-item');

    if (gInput) gInput.value = item.garment_type || '';
    if (qInput) {
      qInput.value = String(Math.max(1, AppModels.parseInteger(item.quantity || 1)));
      qInput.addEventListener('input', () => this.syncOrderItemsTotal());
    }
    if (pInput) {
      pInput.value = item.price ? String(AppModels.parseInteger(item.price)) : '';
      pInput.addEventListener('input', () => this.syncOrderItemsTotal());
    }
    if (dInput) dInput.value = item.description || '';
    if (removeBtn) {
      removeBtn.addEventListener('click', () => {
        row.remove();
        this._refreshOrderItemNumbers();
        this.syncOrderItemsTotal();
      });
    }

    container.appendChild(row);
    this._refreshOrderItemNumbers();
  },

  syncOrderItemsTotal() {
    const primQtyEl = document.getElementById('order-primary-item-qty');
    const primPriceEl = document.getElementById('order-primary-item-price');
    const totalEl = document.getElementById('order-total-amount');
    if (!totalEl) return;

    const pQty = Math.max(1, AppModels.parseInteger(primQtyEl ? primQtyEl.value : 1));
    const pPrice = Math.max(0, AppModels.parseInteger(primPriceEl ? primPriceEl.value : 0));

    let hasAnyItemPrice = pPrice > 0;
    let total = pPrice * pQty;

    document.querySelectorAll('#order-extra-items-container .order-extra-item-row').forEach(row => {
      const q = Math.max(1, AppModels.parseInteger(row.querySelector('.order-item-qty')?.value || 1));
      const p = Math.max(0, AppModels.parseInteger(row.querySelector('.order-item-price')?.value || 0));
      if (p > 0) hasAnyItemPrice = true;
      total += p * q;
    });

    if (hasAnyItemPrice) {
      totalEl.value = String(total);
      this.updateOrderFinancialPreview();
    }
  },

  collectOrderItemsFromForm() {
    const primaryGarment = (document.getElementById('order-garment-type')?.value || '').trim();
    const primaryDesc = (document.getElementById('order-description')?.value || '').trim();
    const primaryQty = Math.max(1, AppModels.parseInteger(document.getElementById('order-primary-item-qty')?.value || 1));
    const primaryPrice = Math.max(0, AppModels.parseInteger(document.getElementById('order-primary-item-price')?.value || 0));

    const items = [];
    if (primaryGarment) {
      items.push({
        garment_type: primaryGarment,
        description: primaryDesc,
        quantity: primaryQty,
        price: primaryPrice
      });
    }

    document.querySelectorAll('#order-extra-items-container .order-extra-item-row').forEach(row => {
      const g = (row.querySelector('.order-item-garment')?.value || '').trim();
      const d = (row.querySelector('.order-item-description')?.value || '').trim();
      const q = Math.max(1, AppModels.parseInteger(row.querySelector('.order-item-qty')?.value || 1));
      const p = Math.max(0, AppModels.parseInteger(row.querySelector('.order-item-price')?.value || 0));
      if (g) {
        items.push({
          garment_type: g,
          description: d,
          quantity: q,
          price: p
        });
      }
    });

    return items;
  },

  openNewOrderForClient(clientId) {
    this.openNewOrderModal(clientId);
  },

  async editOrder(orderId) {
    if (!this.requireAdmin('MODIFICATION_COMMANDE', 'orders', orderId)) return;
    const order = await atelierDB.getById('orders', orderId);
    if (!order) return;
    const clients = await atelierDB.getAll('clients');
    const tailors = await atelierDB.getAll('tailors');
    const sel = document.getElementById('order-client-id');
    sel.innerHTML = '';
    clients.forEach(c => {
      const o = document.createElement('option');
      o.value = c.id; o.textContent = c.full_name + ' (' + c.phone + ')';
      sel.appendChild(o);
    });
    sel.value = order.client_id;
    const tSel = document.getElementById('order-tailor-id');
    tSel.innerHTML = '<option value="">-- Aucun ouvrier assigne --</option>';
    tailors.forEach(t => {
      const o = document.createElement('option');
      o.value = t.id; o.textContent = t.full_name + ' (' + (t.specialty || 'Couturier') + ')';
      tSel.appendChild(o);
    });
    if (order.tailor_id) tSel.value = order.tailor_id;
    document.getElementById('modal-order-title').textContent = 'Modifier : ' + order.order_number;
    document.getElementById('order-id').value = order.id;
    this.clearOrderExtraItems();
    const primQtyEl = document.getElementById('order-primary-item-qty');
    const primPriceEl = document.getElementById('order-primary-item-price');
    if (Array.isArray(order.items) && order.items.length > 0) {
      const first = order.items[0];
      document.getElementById('order-garment-type').value = first.garment_type || '';
      document.getElementById('order-description').value = first.description || '';
      if (primQtyEl) primQtyEl.value = String(Math.max(1, AppModels.parseInteger(first.quantity || 1)));
      if (primPriceEl) primPriceEl.value = first.price ? String(AppModels.parseInteger(first.price)) : '';
      order.items.slice(1).forEach(extra => this.addOrderItemRow(extra));
    } else {
      document.getElementById('order-garment-type').value = order.garment_type || '';
      document.getElementById('order-description').value = order.description || '';
      if (primQtyEl) primQtyEl.value = '1';
      if (primPriceEl) primPriceEl.value = '';
    }
    document.getElementById('order-supplies-cost').value = order.supplies_cost || '';
    document.getElementById('order-status').value = order.status || 'EN_ATTENTE';
    document.getElementById('order-deposit-date').value = order.deposit_date || '';
    document.getElementById('order-fitting-date').value = order.fitting_date || '';
    document.getElementById('order-delivery-date').value = order.delivery_date || '';
    const invList = await atelierDB.getByIndex('invoices', 'order_id', orderId);
    if (invList.length > 0) {
      document.getElementById('order-total-amount').value = invList[0].total_amount || '';
      document.getElementById('order-advance-paid').value = invList[0].advance_paid || '';
    } else {
      document.getElementById('order-total-amount').value = '';
      document.getElementById('order-advance-paid').value = '';
    }
    const safeImg = AppModels.sanitizeImageSrc(order.model_image_url, '');
    if (safeImg) {
      document.getElementById('order-photo-data').value = safeImg;
      document.getElementById('order-photo-preview-img').src = safeImg;
      document.getElementById('order-photo-preview-container').style.display = 'block';
    } else { this.removeOrderPhoto(); }
    const delBtn = document.getElementById('btn-delete-order');
    if (delBtn) delBtn.style.display = 'inline-flex';
    this.updateOrderFinancialPreview();
    this.openModal('modal-order');
  },

  async deleteCurrentOrder() {
    const orderId = document.getElementById('order-id').value;
    if (!orderId) {
      if (!confirm('Effacer et annuler cette nouvelle commande ?')) return;
      document.getElementById('order-form').reset();
      this.removeOrderPhoto();
      this.updateOrderFinancialPreview();
      this.closeModal('modal-order');
      this.showToast('Nouvelle commande annulée.', 'info');
      return;
    }
    if (!this.requireAdmin('SUPPRESSION_COMMANDE', 'orders', orderId)) return;
    const order = await atelierDB.getById('orders', orderId);
    if (!order) return;
    if (!confirm('Supprimer la commande ' + order.order_number + ' ? La facture sera aussi supprimée.')) return;
    const invList = await atelierDB.getByIndex('invoices', 'order_id', orderId);
    const cashMovements = await atelierDB.getAll('cash_movements');
    for (const inv of invList) {
      for (const cm of cashMovements.filter(m => m.invoice_id === inv.id)) {
        await atelierDB.delete('cash_movements', cm.id);
      }
      await atelierDB.delete('invoices', inv.id);
    }
    await atelierDB.delete('orders', orderId);
    const actor = this.getCurrentUser();
    await atelierDB.logAudit({
      username: actor ? actor.username : 'admin',
      role: actor ? actor.role : 'admin',
      operation: 'SUPPRESSION_COMMANDE',
      targetType: 'orders',
      targetNumber: order.order_number || orderId,
      result: 'SUCCÈS'
    });
    this.closeModal('modal-order');
    this.showToast('Commande supprimée.', 'info');
    await this.renderCurrentView();
  },

  // Gestion de la photo de modèle/tissu
  handleOrderPhotoUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    const allowedTypes = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
    if (!allowedTypes.includes(file.type)) {
      this.showToast('Format image non autorisé. Utilisez JPEG, PNG, WEBP ou GIF.', 'danger');
      event.target.value = '';
      return;
    }
    const maxBytes = 2 * 1024 * 1024;
    if (file.size > maxBytes) {
      this.showToast('L’image est trop volumineuse (max 2 Mo).', 'warning');
      event.target.value = '';
      return;
    }

    const reader = new FileReader();
    reader.onload = (e) => {
      const base64 = AppModels.sanitizeImageSrc(e.target.result, '');
      if (!base64) {
        this.showToast('Fichier image invalide.', 'danger');
        return;
      }
      document.getElementById('order-photo-data').value = base64;
      document.getElementById('order-photo-preview-img').src = base64;
      document.getElementById('order-photo-preview-container').style.display = 'block';
    };
    reader.readAsDataURL(file);
  },

  removeOrderPhoto() {
    const input = document.getElementById('order-photo-input');
    if (input) input.value = '';
    const dataInput = document.getElementById('order-photo-data');
    if (dataInput) dataInput.value = '';
    const prev = document.getElementById('order-photo-preview-container');
    if (prev) prev.style.display = 'none';
  },

  updateOrderFinancialPreview() {
    const total = document.getElementById('order-total-amount').value;
    const advance = document.getElementById('order-advance-paid').value;
    const fin = AppModels.computeInvoiceFinancials(total, advance);

    const prev = document.getElementById('order-balance-preview');
    if (prev) {
      prev.textContent = AppModels.formatFCFA(fin.balance_due);
      prev.style.color = fin.balance_due <= 0 ? 'var(--success)' : 'var(--danger)';
    }
  },

  async saveOrder(event) {
    event.preventDefault();
    if (!this.hasPermission('orders')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const existingOrderId = document.getElementById('order-id').value;
    if (existingOrderId && !this.requireAdmin('MODIFICATION_COMMANDE', 'orders', existingOrderId)) {
      return;
    }
    const existingOrder = existingOrderId ? await atelierDB.getById('orders', existingOrderId) : null;
    const orderId = existingOrderId || AppModels.generateId('ord');
    const clientId = document.getElementById('order-client-id').value;
    const tailorId = document.getElementById('order-tailor-id').value || null;
    const items = this.collectOrderItemsFromForm();
    if (items.length === 0) {
      this.showToast('Veuillez saisir au moins un modèle / type de tenue.', 'warning');
      return;
    }
    const garmentType = items.length === 1
      ? (items[0].quantity > 1 ? `${items[0].quantity}x ${items[0].garment_type}` : items[0].garment_type)
      : items.map(it => (it.quantity > 1 ? `${it.quantity}x ${it.garment_type}` : it.garment_type)).join(' + ');
    const description = items.length === 1
      ? items[0].description
      : items
          .map((it, idx) => `${idx + 1}. ${it.garment_type}${it.description ? ' : ' + it.description : ''}`)
          .join(' | ');
    const suppliesCost = AppModels.parseInteger(document.getElementById('order-supplies-cost').value);
    const rawPhoto = document.getElementById('order-photo-data').value || null;
    const photoData = rawPhoto ? (AppModels.sanitizeImageSrc(rawPhoto, '') || null) : null;

    const depositDate = document.getElementById('order-deposit-date').value;
    const fittingDate = document.getElementById('order-fitting-date').value;
    const deliveryDate = document.getElementById('order-delivery-date').value;
    const status = document.getElementById('order-status').value;

    const totalAmount = AppModels.parseInteger(document.getElementById('order-total-amount').value);
    const advancePaid = AppModels.parseInteger(document.getElementById('order-advance-paid').value);
    const paymentMethod = document.getElementById('order-payment-method').value;

    const allOrders = await atelierDB.getAll('orders');
    const countOrders = allOrders.length + 1;
    const orderNum = existingOrder ? existingOrder.order_number : `CMD-2026-${String(countOrders).padStart(5, '0')}`;

    const orderData = {
      id: orderId,
      order_number: orderNum,
      client_id: clientId,
      tailor_id: tailorId,
      garment_type: garmentType,
      description,
      items,
      supplies_cost: suppliesCost,
      model_image_url: photoData,
      deposit_date: depositDate,
      fitting_date: fittingDate,
      delivery_date: deliveryDate,
      status,
      created_at: existingOrder ? existingOrder.created_at : new Date().toISOString()
    };

    await atelierDB.put('orders', orderData);

    // Création ou mise à jour de facture
    const fin = AppModels.computeInvoiceFinancials(totalAmount, advancePaid);
    const existingInvoices = existingOrderId ? await atelierDB.getByIndex('invoices', 'order_id', orderId) : [];
    const existingInv = existingInvoices.length > 0 ? existingInvoices[0] : null;
    const allInvoices = await atelierDB.getAll('invoices');
    const invoiceNum = existingInv ? existingInv.invoice_number : `FAC-2026-${String(allInvoices.length + 1).padStart(5, '0')}`;

    const payments = existingInv && Array.isArray(existingInv.payments) ? [...existingInv.payments] : [];
    let initialPaymentId = null;
    if (!existingInv && advancePaid > 0) {
      initialPaymentId = AppModels.generateId('pay');
      payments.push({
        id: initialPaymentId,
        date: depositDate || new Date().toISOString().split('T')[0],
        amount: advancePaid,
        method: paymentMethod,
        note: 'Avance à la commande'
      });
    }

    const invoiceData = {
      id: existingInv ? existingInv.id : AppModels.generateId('inv'),
      invoice_number: invoiceNum,
      order_id: orderId,
      client_id: clientId,
      total_amount: fin.total_amount,
      advance_paid: fin.advance_paid,
      balance_due: fin.balance_due,
      payment_status: fin.payment_status,
      payments,
      issued_at: existingInv ? existingInv.issued_at : new Date().toISOString()
    };

    await atelierDB.put('invoices', invoiceData);

    const actor = this.getCurrentUser();
    if (!existingInv && advancePaid > 0) {
      await atelierDB.put('cash_movements', {
        id: AppModels.generateId('cm'),
        type: 'ENCAISSEMENT',
        direction: 'IN',
        date: depositDate || new Date().toISOString().split('T')[0],
        amount: advancePaid,
        method: paymentMethod || 'Espèces',
        category: 'Acompte Commande',
        description: `Encaissement ${invoiceNum} (${orderNum}) - Avance à la commande`,
        reference: invoiceNum,
        invoice_id: invoiceData.id,
        payment_id: initialPaymentId,
        order_id: orderId,
        client_id: clientId,
        created_by: actor ? actor.username : 'système',
        created_at: new Date().toISOString()
      });
    } else if (existingInv && fin.advance_paid > (existingInv.advance_paid || 0)) {
      const diff = fin.advance_paid - (existingInv.advance_paid || 0);
      await atelierDB.put('cash_movements', {
        id: AppModels.generateId('cm'),
        type: 'ENCAISSEMENT',
        direction: 'IN',
        date: new Date().toISOString().split('T')[0],
        amount: diff,
        method: paymentMethod || 'Espèces',
        category: 'Ajustement Facture',
        description: `Encaissement complémentaire ${invoiceNum} (${orderNum})`,
        reference: invoiceNum,
        invoice_id: invoiceData.id,
        order_id: orderId,
        client_id: clientId,
        created_by: actor ? actor.username : 'système',
        created_at: new Date().toISOString()
      });
    }

    // Enregistrement automatique de dépense fourniture si nouvelle commande
    if (!existingOrder && suppliesCost > 0) {
      const expId = AppModels.generateId('exp');
      const expDate = depositDate || new Date().toISOString().split('T')[0];
      const expDesc = `Fournitures pour ${orderNum} (${garmentType})`;
      await atelierDB.put('expenses', {
        id: expId,
        date: expDate,
        category: 'Fournitures',
        description: expDesc,
        amount: suppliesCost,
        order_id: orderId
      });
      await atelierDB.put('cash_movements', {
        id: AppModels.generateId('cm'),
        type: 'DEPENSE',
        direction: 'OUT',
        date: expDate,
        amount: suppliesCost,
        method: 'Caisse',
        category: 'Fournitures',
        description: expDesc,
        reference: expId,
        expense_id: expId,
        order_id: orderId,
        created_by: actor ? actor.username : 'système',
        created_at: new Date().toISOString()
      });
    }

    this.closeModal('modal-order');
    this.showToast(`Commande ${orderNum} enregistrée ! Facture ${invoiceNum} créée.`, 'success');
    await this.renderCurrentView();

    await this.openInvoicePreview(invoiceData.id);
  },

  /* ==========================================================================
     MODULE 5 : FACTURATION & GESTION DE CAISSE (RECETTES, DÉPENSES & BÉNÉFICES)
     ========================================================================== */
  async renderInvoices() {
    const invoices = await atelierDB.getAll('invoices');
    const expenses = await atelierDB.getAll('expenses');
    const orders = await atelierDB.getAll('orders');
    const clients = await atelierDB.getAll('clients');

    let totalIn = 0;
    invoices.forEach(inv => totalIn += (inv.advance_paid || 0));

    let totalOut = 0;
    expenses.forEach(exp => totalOut += (exp.amount || 0));

    const netProfit = totalIn - totalOut;

    document.getElementById('cashier-total-in').textContent = AppModels.formatFCFA(totalIn);
    document.getElementById('cashier-total-out').textContent = AppModels.formatFCFA(totalOut);
    const netElem = document.getElementById('cashier-net-profit');
    netElem.textContent = AppModels.formatFCFA(netProfit);
    netElem.style.color = netProfit >= 0 ? 'var(--primary)' : 'var(--danger)';

    if (this.cashierTab === 'invoices') {
      this.renderInvoicesTable(invoices, orders, clients);
    } else {
      this.renderExpensesTable(expenses);
    }
  },

  switchCashierTab(tab) {
    this.cashierTab = tab;
    const invBtn = document.getElementById('tab-btn-invoices');
    const expBtn = document.getElementById('tab-btn-expenses');
    const invSec = document.getElementById('cashier-invoices-section');
    const expSec = document.getElementById('cashier-expenses-section');

    if (tab === 'invoices') {
      invBtn.classList.add('active');
      expBtn.classList.remove('active');
      invSec.style.display = 'block';
      expSec.style.display = 'none';
    } else {
      invBtn.classList.remove('active');
      expBtn.classList.add('active');
      invSec.style.display = 'none';
      expSec.style.display = 'block';
    }
    this.renderInvoices();
  },

  renderInvoicesTable(invoices, orders, clients) {
    const ordersMap = {};
    orders.forEach(o => ordersMap[o.id] = o);

    const clientsMap = {};
    clients.forEach(c => clientsMap[c.id] = c);

    const searchText = (document.getElementById('invoices-search-input')?.value || '').toLowerCase().trim();
    const statusFilter = document.getElementById('invoices-status-filter')?.value || 'ALL';

    const filtered = invoices.filter(inv => {
      const client = clientsMap[inv.client_id] || { full_name: '' };
      const order = ordersMap[inv.order_id] || { order_number: '' };

      const matchText = (inv.invoice_number || '').toLowerCase().includes(searchText) ||
                        (order.order_number || '').toLowerCase().includes(searchText) ||
                        (client.full_name || '').toLowerCase().includes(searchText);

      const matchStatus = (statusFilter === 'ALL') || (inv.payment_status === statusFilter);

      return matchText && matchStatus;
    });

    const tbody = document.getElementById('invoices-table-body');
    tbody.innerHTML = '';

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding: 20px; color: #64748b;">Aucune facture trouvée.</td></tr>`;
      return;
    }

    filtered.forEach(inv => {
      const client = clientsMap[inv.client_id] || { full_name: 'Inconnu' };
      const order = ordersMap[inv.order_id] || { order_number: '-' };
      const payDef = AppModels.PAYMENT_STATUSES[inv.payment_status] || { label: inv.payment_status, badgeClass: 'badge-warning' };

      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><strong>${this._esc(inv.invoice_number)}</strong></td>
        <td>${this._esc(order.order_number)}</td>
        <td><strong>${this._esc(client.full_name)}</strong></td>
        <td><strong>${this._esc(AppModels.formatFCFA(inv.total_amount))}</strong></td>
        <td style="color: var(--success); font-weight: 600;">${this._esc(AppModels.formatFCFA(inv.advance_paid))}</td>
        <td style="color: ${inv.balance_due > 0 ? 'var(--danger)' : 'var(--success)'}; font-weight: 800;">
          ${this._esc(AppModels.formatFCFA(inv.balance_due))}
        </td>
        <td><span class="badge ${this._esc(payDef.badgeClass)}">${this._esc(payDef.label)}</span></td>
        <td style="text-align: right;">
          <div style="display: flex; gap: 6px; justify-content: flex-end;">
            ${inv.balance_due > 0 ? `<button type="button" class="btn btn-sm btn-indigo js-inv-pay" title="Encaisser acompte">+ Encaisser</button>` : ''}
            <button type="button" class="btn btn-sm btn-secondary js-inv-view">Voir Reçu</button>
          </div>
        </td>
      `;
      const payBtn = tr.querySelector('.js-inv-pay');
      if (payBtn) payBtn.addEventListener('click', () => this.openPaymentModal(inv.id));
      tr.querySelector('.js-inv-view').addEventListener('click', () => this.openInvoicePreview(inv.id));
      tbody.appendChild(tr);
    });
  },

  renderExpensesTable(expenses) {
    const tbody = document.getElementById('expenses-table-body');
    tbody.innerHTML = '';

    if (expenses.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; padding: 20px; color: #64748b;">Aucune dépense enregistrée.</td></tr>`;
      return;
    }

    const sorted = [...expenses].sort((a, b) => new Date(b.date || 0) - new Date(a.date || 0));

    sorted.forEach(exp => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${this._esc(AppModels.formatDate(exp.date))}</td>
        <td><span class="badge badge-info">${this._esc(exp.category)}</span></td>
        <td>${this._esc(exp.description)}</td>
        <td style="color: var(--danger); font-weight: 700;">-${this._esc(AppModels.formatFCFA(exp.amount))}</td>
        <td style="text-align: right;">
          <button type="button" class="btn btn-sm btn-secondary js-exp-del" style="color: var(--danger);">Supprimer</button>
        </td>
      `;
      tr.querySelector('.js-exp-del').addEventListener('click', () => this.deleteExpense(exp.id));
      tbody.appendChild(tr);
    });
  },

  filterInvoices() {
    this.renderInvoices();
  },

  openNewExpenseModal() {
    if (!this.hasPermission('invoices') && !this.hasPermission('caisse')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    document.getElementById('expense-date').value = new Date().toISOString().split('T')[0];
    document.getElementById('expense-amount').value = '';
    document.getElementById('expense-description').value = '';
    document.getElementById('expense-category').value = 'Fournitures';
    this.openModal('modal-expense');
  },

  async saveExpense(event) {
    event.preventDefault();
    if (!this.hasPermission('invoices') && !this.hasPermission('caisse')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const date = document.getElementById('expense-date').value;
    const category = document.getElementById('expense-category').value;
    const amount = AppModels.parseInteger(document.getElementById('expense-amount').value);
    const description = document.getElementById('expense-description').value.trim();

    if (amount <= 0) {
      this.showToast('Veuillez saisir un montant valide.', 'warning');
      return;
    }

    const exp = {
      id: AppModels.generateId('exp'),
      date,
      category,
      amount,
      description
    };

    await atelierDB.put('expenses', exp);
    const actor = this.getCurrentUser();
    await atelierDB.put('cash_movements', {
      id: AppModels.generateId('cm'),
      type: 'DEPENSE',
      direction: 'OUT',
      date,
      amount,
      method: 'Caisse',
      category: category || 'Dépense',
      description,
      reference: exp.id,
      expense_id: exp.id,
      order_id: null,
      created_by: actor ? actor.username : 'système',
      created_at: new Date().toISOString()
    });
    this.closeModal('modal-expense');
    this.showToast(`Dépense de ${AppModels.formatFCFA(amount)} enregistrée et déduite de la caisse.`, 'success');
    await this.renderCurrentView();
  },

  async deleteExpense(id) {
    if (!this.requireAdmin('SUPPRESSION_DEPENSE', 'expenses', id)) return;
    if (confirm('Supprimer cette écriture de dépense ?')) {
      await atelierDB.delete('expenses', id);
      const movements = await atelierDB.getAll('cash_movements');
      for (const m of movements.filter(cm => cm.expense_id === id)) {
        await atelierDB.delete('cash_movements', m.id);
      }
      this.showToast('Dépense supprimée et caisse mise à jour.', 'info');
      await this.renderCurrentView();
    }
  },

  async viewInvoiceByOrderId(orderId) {
    const invoices = await atelierDB.getByIndex('invoices', 'order_id', orderId);
    if (invoices.length > 0) {
      await this.openInvoicePreview(invoices[0].id);
    } else {
      this.showToast('Facture introuvable pour cette commande.', 'danger');
    }
  },

  async openInvoicePreview(invoiceId) {
    const invoice = await atelierDB.getById('invoices', invoiceId);
    if (!invoice) return;

    const order = await atelierDB.getById('orders', invoice.order_id) || {};
    const client = await atelierDB.getById('clients', invoice.client_id) || {};
    const workshop = await atelierDB.getAllSettings();

    this.currentInvoiceData = { invoice, order, client, workshop };
    this.renderInvoicePreviewHTML();
    this.openModal('modal-invoice-preview');
  },

  switchInvoicePreviewFormat(format) {
    this.currentPreviewFormat = format;
    const a4Btn = document.getElementById('btn-format-a4');
    const recBtn = document.getElementById('btn-format-receipt');

    if (format === 'a4') {
      a4Btn.classList.add('active');
      recBtn.classList.remove('active');
    } else {
      a4Btn.classList.remove('active');
      recBtn.classList.add('active');
    }

    this.renderInvoicePreviewHTML();
  },

  renderInvoicePreviewHTML() {
    if (!this.currentInvoiceData) return;
    const target = document.getElementById('printable-invoice-content');
    target.innerHTML = PDFGenerator.generateInvoiceHTML(this.currentInvoiceData, this.currentPreviewFormat);
  },

  printCurrentInvoice() {
    if (!this.currentInvoiceData) return;
    PDFGenerator.printInvoice(this.currentInvoiceData.invoice.id, this.currentPreviewFormat);
  },

  async downloadCurrentInvoicePDF() {
    if (!this.currentInvoiceData) return;
    try {
      await PDFGenerator.downloadPDF(this.currentInvoiceData, this.currentPreviewFormat);
      this.showToast('Facture PDF téléchargée !', 'success');
    } catch (err) {
      console.error('Erreur génération PDF:', err);
      this.showToast('Erreur lors de la génération du PDF.', 'danger');
    }
  },

  async shareCurrentInvoiceWhatsApp() {
    if (!this.currentInvoiceData) return;
    await PDFGenerator.shareInvoice(this.currentInvoiceData);
  },

  openPaymentModal(invoiceId) {
    if (!this.isAdmin() && !this.hasPermission('pay_invoices')) {
      this.showRestrictedMessage();
      return;
    }
    atelierDB.getById('invoices', invoiceId).then(invoice => {
      if (!invoice) return;
      this.currentPaymentBalance = Math.max(0, AppModels.parseInteger(invoice.balance_due));
      document.getElementById('payment-invoice-id').value = invoice.id;
      document.getElementById('payment-current-balance-display').textContent = AppModels.formatFCFA(this.currentPaymentBalance);
      const amountInput = document.getElementById('payment-amount');
      amountInput.max = this.currentPaymentBalance > 0 ? this.currentPaymentBalance : '';
      amountInput.value = this.currentPaymentBalance > 0 ? this.currentPaymentBalance : '';
      document.getElementById('payment-note').value = '';
      this.updatePaymentPreview();
      this.openModal('modal-payment');
    });
  },

  fillExactBalancePayment() {
    const amountInput = document.getElementById('payment-amount');
    if (amountInput && this.currentPaymentBalance !== undefined) {
      amountInput.value = this.currentPaymentBalance;
      this.updatePaymentPreview();
    }
  },

  updatePaymentPreview() {
    const preview = document.getElementById('payment-remaining-after');
    if (!preview) return;
    const balance = this.currentPaymentBalance || 0;
    const entered = AppModels.parseInteger(document.getElementById('payment-amount').value);
    if (entered <= 0) {
      preview.textContent = '';
      return;
    }
    if (entered > balance) {
      preview.style.color = 'var(--danger)';
      preview.textContent = `⚠️ Le montant dépasse le solde restant (${AppModels.formatFCFA(balance)}).`;
      return;
    }
    const remaining = balance - entered;
    if (remaining === 0) {
      preview.style.color = 'var(--success)';
      preview.textContent = '✅ La facture sera entièrement soldée (Reste : 0 FCFA).';
    } else {
      preview.style.color = '#d97706';
      preview.textContent = `Paiement partiel — Nouveau reste à payer : ${AppModels.formatFCFA(remaining)}`;
    }
  },

  recordNewPaymentForCurrentInvoice() {
    if (!this.currentInvoiceData) return;
    this.openPaymentModal(this.currentInvoiceData.invoice.id);
  },

  _isSavingPayment: false,

  confirmDialog(message, title = 'Confirmation') {
    const modal = document.getElementById('modal-confirm-dialog');
    const msgEl = document.getElementById('confirm-dialog-message');
    const titleEl = document.getElementById('confirm-dialog-title');
    const okBtn = document.getElementById('confirm-dialog-ok');
    const cancelBtn = document.getElementById('confirm-dialog-cancel');
    const closeBtn = document.getElementById('confirm-dialog-close');

    if (!modal || !msgEl || !okBtn || !cancelBtn) {
      return Promise.resolve(confirm(message));
    }

    return new Promise((resolve) => {
      if (titleEl) titleEl.textContent = title;
      msgEl.textContent = message;
      modal.classList.add('active');

      const cleanup = (result) => {
        modal.classList.remove('active');
        okBtn.onclick = null;
        cancelBtn.onclick = null;
        if (closeBtn) closeBtn.onclick = null;
        resolve(result);
      };

      okBtn.onclick = () => cleanup(true);
      cancelBtn.onclick = () => cleanup(false);
      if (closeBtn) closeBtn.onclick = () => cleanup(false);
    });
  },

  async savePayment(event) {
    event.preventDefault();
    if (!this.isAdmin() && !this.hasPermission('pay_invoices')) {
      this.showRestrictedMessage();
      return;
    }
    if (this._isSavingPayment) return;

    const invoiceId = document.getElementById('payment-invoice-id').value;
    const amount = AppModels.parseInteger(document.getElementById('payment-amount').value);
    const date = document.getElementById('payment-date').value;
    const method = document.getElementById('payment-method').value;
    const note = document.getElementById('payment-note').value.trim();

    if (amount <= 0) {
      this.showToast('Veuillez saisir un montant valide.', 'warning');
      return;
    }

    const invoice = await atelierDB.getById('invoices', invoiceId);
    if (!invoice) {
      this.showToast('Facture introuvable.', 'danger');
      return;
    }

    const currentBalance = Math.max(0, AppModels.parseInteger(invoice.balance_due));
    if (amount > currentBalance) {
      this.showToast(`Le montant saisi dépasse le reste à payer (${AppModels.formatFCFA(currentBalance)}).`, 'warning');
      return;
    }

    const confirmed = await this.confirmDialog(
      `Confirmez-vous l'enregistrement de cet encaissement (${AppModels.formatFCFA(amount)}) ?`,
      'Confirmation d\'encaissement'
    );
    if (!confirmed) return;

    if (this._isSavingPayment) return;
    this._isSavingPayment = true;
    const submitBtn = event.target ? event.target.querySelector('button[type="submit"]') : null;
    if (submitBtn) submitBtn.disabled = true;

    try {
      if (!invoice.payments) invoice.payments = [];
      const payId = AppModels.generateId('pay');
      const payNote = note || (amount === currentBalance ? 'Solde final' : 'Paiement partiel');
      invoice.payments.push({
        id: payId,
        date,
        amount,
        method,
        note: payNote
      });

      const newAdvance = AppModels.parseInteger(invoice.advance_paid) + amount;
      const fin = AppModels.computeInvoiceFinancials(invoice.total_amount, newAdvance);

      invoice.advance_paid = fin.advance_paid;
      invoice.balance_due = fin.balance_due;
      invoice.payment_status = fin.payment_status;

      await atelierDB.put('invoices', invoice, { isPayment: true });

      const actor = this.getCurrentUser();
      await atelierDB.put('cash_movements', {
        id: AppModels.generateId('cm'),
        type: 'ENCAISSEMENT',
        direction: 'IN',
        date: date || new Date().toISOString().split('T')[0],
        amount,
        method: method || 'Espèces',
        category: amount === currentBalance ? 'Solde Facture' : 'Acompte Facture',
        description: `Encaissement ${invoice.invoice_number} - ${payNote}`,
        reference: invoice.invoice_number,
        invoice_id: invoice.id,
        payment_id: payId,
        order_id: invoice.order_id || null,
        client_id: invoice.client_id || null,
        created_by: actor ? actor.username : 'système',
        created_at: new Date().toISOString()
      });

      this.closeModal('modal-payment');
      this.showToast('Encaissement validé et ajouté à la caisse', 'success');

      if (this.currentInvoiceData && this.currentInvoiceData.invoice.id === invoiceId) {
        await this.openInvoicePreview(invoiceId);
      }
      await this.renderCurrentView();
    } catch (err) {
      console.error('Erreur enregistrement encaissement:', err);
      this.showToast(err.message || 'Erreur lors de l\'enregistrement de l\'encaissement.', 'danger');
    } finally {
      this._isSavingPayment = false;
      if (submitBtn) submitBtn.disabled = false;
    }
  },

  /* ==========================================================================
     MODULE 5B : CAISSE & VERSEMENTS BANCAIRES
     ========================================================================== */
  async syncLegacyCashMovementsIfNeeded() {
    if (localStorage.getItem('atelierpro_cash_migrated_v1') === 'true') return;
    const existing = await atelierDB.getAll('cash_movements');
    if (existing.length === 0) {
      const invoices = await atelierDB.getAll('invoices');
      const expenses = await atelierDB.getAll('expenses');

      for (const inv of invoices) {
        const payments = Array.isArray(inv.payments) ? inv.payments : [];
        if (payments.length > 0) {
          for (const p of payments) {
            const amt = AppModels.parseInteger(p.amount);
            if (amt <= 0) continue;
            await atelierDB.put('cash_movements', {
              id: AppModels.generateId('cm'),
              type: 'ENCAISSEMENT',
              direction: 'IN',
              date: p.date || (inv.issued_at ? inv.issued_at.split('T')[0] : new Date().toISOString().split('T')[0]),
              amount: amt,
              method: p.method || 'Espèces',
              category: 'Acompte Facture',
              description: `Encaissement ${inv.invoice_number}${p.note ? ' - ' + p.note : ''}`,
              reference: inv.invoice_number,
              invoice_id: inv.id,
              payment_id: p.id || null,
              order_id: inv.order_id || null,
              client_id: inv.client_id || null,
              created_by: 'migration',
              created_at: inv.issued_at || new Date().toISOString()
            });
          }
        } else if (AppModels.parseInteger(inv.advance_paid) > 0) {
          await atelierDB.put('cash_movements', {
            id: AppModels.generateId('cm'),
            type: 'ENCAISSEMENT',
            direction: 'IN',
            date: inv.issued_at ? inv.issued_at.split('T')[0] : new Date().toISOString().split('T')[0],
            amount: AppModels.parseInteger(inv.advance_paid),
            method: 'Espèces',
            category: 'Acompte Facture',
            description: `Encaissement ${inv.invoice_number}`,
            reference: inv.invoice_number,
            invoice_id: inv.id,
            order_id: inv.order_id || null,
            client_id: inv.client_id || null,
            created_by: 'migration',
            created_at: inv.issued_at || new Date().toISOString()
          });
        }
      }

      for (const exp of expenses) {
        const amt = AppModels.parseInteger(exp.amount);
        if (amt <= 0) continue;
        await atelierDB.put('cash_movements', {
          id: AppModels.generateId('cm'),
          type: 'DEPENSE',
          direction: 'OUT',
          date: exp.date || new Date().toISOString().split('T')[0],
          amount: amt,
          method: 'Caisse',
          category: exp.category || 'Dépense',
          description: exp.description || 'Dépense atelier',
          reference: exp.id,
          expense_id: exp.id,
          order_id: exp.order_id || null,
          created_by: 'migration',
          created_at: exp.created_at || new Date().toISOString()
        });
      }
    }
    localStorage.setItem('atelierpro_cash_migrated_v1', 'true');
  },

  async getCaisseSummary() {
    const movements = await atelierDB.getAll('cash_movements');
    let totalIn = 0;
    let totalExpenses = 0;
    let totalBank = 0;

    movements.forEach(m => {
      const amt = Math.max(0, AppModels.parseInteger(m.amount));
      if (m.type === 'ENCAISSEMENT') {
        totalIn += amt;
      } else if (m.type === 'DEPENSE') {
        totalExpenses += amt;
      } else if (m.type === 'VIREMENT_BANQUE') {
        totalBank += amt;
      }
    });

    const balance = totalIn - totalExpenses - totalBank;
    return { movements, totalIn, totalExpenses, totalBank, balance };
  },

  async renderCaisse() {
    if (!this.hasPermission('caisse')) return;
    const summary = await this.getCaisseSummary();
    this.currentCaisseBalance = summary.balance;

    const balEl = document.getElementById('caisse-current-balance');
    const inEl = document.getElementById('caisse-total-in');
    const expEl = document.getElementById('caisse-total-expenses');
    const bankEl = document.getElementById('caisse-total-bank');

    if (balEl) {
      balEl.textContent = AppModels.formatFCFA(summary.balance);
      balEl.style.color = summary.balance >= 0 ? 'var(--primary)' : 'var(--danger)';
    }
    if (inEl) inEl.textContent = AppModels.formatFCFA(summary.totalIn);
    if (expEl) expEl.textContent = AppModels.formatFCFA(summary.totalExpenses);
    if (bankEl) bankEl.textContent = AppModels.formatFCFA(summary.totalBank);

    const bankBtn = document.getElementById('btn-caisse-bank-transfer');
    if (bankBtn) {
      bankBtn.style.display = (this.isAdmin() || this.hasPermission('bank_transfer')) ? 'inline-flex' : 'none';
    }

    // Calcul du solde progressif en ordre chronologique
    const chronological = [...summary.movements].sort((a, b) => {
      const dA = new Date(a.date || a.created_at || 0).getTime();
      const dB = new Date(b.date || b.created_at || 0).getTime();
      if (dA !== dB) return dA - dB;
      return new Date(a.created_at || 0).getTime() - new Date(b.created_at || 0).getTime();
    });

    let running = 0;
    const enriched = chronological.map(m => {
      const amt = Math.max(0, AppModels.parseInteger(m.amount));
      if (m.type === 'ENCAISSEMENT') running += amt;
      else running -= amt;
      return { ...m, _balanceAfter: running };
    });

    const searchText = (document.getElementById('caisse-search-input')?.value || '').toLowerCase().trim();
    const filterType = this.caisseFilter || 'ALL';

    const filtered = enriched.reverse().filter(m => {
      const matchType = filterType === 'ALL' || m.type === filterType;
      if (!matchType) return false;
      if (!searchText) return true;
      return (
        (m.description || '').toLowerCase().includes(searchText) ||
        (m.reference || '').toLowerCase().includes(searchText) ||
        (m.method || '').toLowerCase().includes(searchText) ||
        (m.bank_name || '').toLowerCase().includes(searchText) ||
        (m.depositor || '').toLowerCase().includes(searchText) ||
        (m.category || '').toLowerCase().includes(searchText)
      );
    });

    const tbody = document.getElementById('caisse-table-body');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 20px; color: #64748b;">Aucun mouvement de caisse trouvé.</td></tr>`;
      return;
    }

    const isAdm = this.isAdmin();
    filtered.forEach(m => {
      let typeBadge = '<span class="badge badge-success">Encaissement</span>';
      let amountHtml = `<span style="color: var(--success); font-weight: 700;">+${this._esc(AppModels.formatFCFA(m.amount))}</span>`;
      let details = this._esc(m.description || '-');
      let refMode = `${this._esc(m.reference || '-')} • ${this._esc(m.method || '-')}`;

      if (m.type === 'DEPENSE') {
        typeBadge = `<span class="badge badge-danger">Dépense (${this._esc(m.category || 'Autre')})</span>`;
        amountHtml = `<span style="color: var(--danger); font-weight: 700;">-${this._esc(AppModels.formatFCFA(m.amount))}</span>`;
        refMode = `${this._esc(m.category || 'Dépense')} • Caisse`;
      } else if (m.type === 'VIREMENT_BANQUE') {
        typeBadge = '<span class="badge badge-info">Versement Banque</span>';
        amountHtml = `<span style="color: #4338ca; font-weight: 700;">-${this._esc(AppModels.formatFCFA(m.amount))}</span>`;
        const bankExtra = m.depositor ? ` (Déposant : ${this._esc(m.depositor)})` : '';
        details = `<strong>${this._esc(m.bank_name || 'Banque')}</strong> — ${this._esc(m.description || 'Versement bancaire')}${bankExtra}`;
        refMode = `${this._esc(m.reference || 'Sans bordereau')} • Banque`;
      }

      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${this._esc(AppModels.formatDate(m.date))}</td>
        <td>${typeBadge}</td>
        <td>${details}</td>
        <td style="font-size: 12px; color: #475569;">${refMode}</td>
        <td>${amountHtml}</td>
        <td style="font-weight: 700; color: ${m._balanceAfter >= 0 ? 'var(--text-main)' : 'var(--danger)'};">${this._esc(AppModels.formatFCFA(m._balanceAfter))}</td>
        <td style="text-align: right;">
          <div style="display: flex; gap: 6px; justify-content: flex-end;">
            ${m.invoice_id ? '<button type="button" class="btn btn-sm btn-secondary js-cm-receipt">Reçu</button>' : ''}
            ${isAdm ? '<button type="button" class="btn btn-sm btn-secondary js-cm-del" style="color: var(--danger);">Supprimer</button>' : ''}
          </div>
        </td>
      `;
      const recBtn = tr.querySelector('.js-cm-receipt');
      if (recBtn) recBtn.addEventListener('click', () => this.openInvoicePreview(m.invoice_id));
      const delBtn = tr.querySelector('.js-cm-del');
      if (delBtn) delBtn.addEventListener('click', () => this.deleteCashMovement(m.id));
      tbody.appendChild(tr);
    });
  },

  switchCaisseFilter(filter) {
    this.caisseFilter = filter;
    const map = {
      ALL: 'tab-caisse-all',
      ENCAISSEMENT: 'tab-caisse-in',
      DEPENSE: 'tab-caisse-expenses',
      VIREMENT_BANQUE: 'tab-caisse-bank'
    };
    Object.values(map).forEach(id => {
      const el = document.getElementById(id);
      if (el) el.classList.remove('active');
    });
    const activeEl = document.getElementById(map[filter]);
    if (activeEl) activeEl.classList.add('active');
    this.renderCaisse();
  },

  filterCaisse() {
    this.renderCaisse();
  },

  async openBankTransferModal() {
    if (!this.isAdmin() && !this.hasPermission('bank_transfer')) {
      const actor = this.getCurrentUser();
      if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
        atelierDB.logAudit({
          username: actor ? actor.username : 'anonyme',
          role: actor ? actor.role : 'aucun',
          operation: 'VIREMENT_BANQUE',
          targetType: 'cash_movements',
          targetNumber: '-',
          result: 'REFUSÉ',
          details: 'Droit Versement / Virement banque non accordé'
        });
      }
      this.showToast('Accès refusé : vous n’avez pas le droit d’effectuer un versement à la banque.', 'danger');
      return;
    }

    const summary = await this.getCaisseSummary();
    this.currentCaisseBalance = summary.balance;

    const balDisplay = document.getElementById('bank-transfer-available-balance');
    if (balDisplay) balDisplay.textContent = AppModels.formatFCFA(summary.balance);

    const amountInput = document.getElementById('bank-transfer-amount');
    if (amountInput) {
      amountInput.value = '';
      amountInput.max = summary.balance > 0 ? summary.balance : '';
    }
    const dateInput = document.getElementById('bank-transfer-date');
    if (dateInput) dateInput.value = new Date().toISOString().split('T')[0];

    const bankInput = document.getElementById('bank-transfer-bank');
    if (bankInput) bankInput.value = '';

    const refInput = document.getElementById('bank-transfer-reference');
    if (refInput) refInput.value = '';

    const user = this.getCurrentUser();
    const depInput = document.getElementById('bank-transfer-depositor');
    if (depInput) depInput.value = user ? (user.fullName || user.username) : '';

    const noteInput = document.getElementById('bank-transfer-note');
    if (noteInput) noteInput.value = '';

    this.updateBankTransferPreview();
    this.openModal('modal-bank-transfer');
  },

  fillFullCashBalanceTransfer() {
    const amountInput = document.getElementById('bank-transfer-amount');
    if (amountInput) {
      amountInput.value = Math.max(0, this.currentCaisseBalance || 0);
      this.updateBankTransferPreview();
    }
  },

  updateBankTransferPreview() {
    const preview = document.getElementById('bank-transfer-remaining-preview');
    if (!preview) return;
    const available = this.currentCaisseBalance || 0;
    const entered = AppModels.parseInteger(document.getElementById('bank-transfer-amount')?.value);

    if (entered <= 0) {
      preview.textContent = '';
      return;
    }
    if (entered > available) {
      preview.style.color = 'var(--danger)';
      preview.textContent = `⚠️ Solde en caisse insuffisant (${AppModels.formatFCFA(available)}).`;
      return;
    }
    const remaining = available - entered;
    preview.style.color = 'var(--success)';
    preview.textContent = `Solde restant en caisse après versement : ${AppModels.formatFCFA(remaining)}`;
  },

  async saveBankTransfer(event) {
    event.preventDefault();
    if (!this.isAdmin() && !this.hasPermission('bank_transfer')) {
      const actor = this.getCurrentUser();
      if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
        atelierDB.logAudit({
          username: actor ? actor.username : 'anonyme',
          role: actor ? actor.role : 'aucun',
          operation: 'VIREMENT_BANQUE',
          targetType: 'cash_movements',
          targetNumber: '-',
          result: 'REFUSÉ',
          details: 'Tentative de versement bancaire sans autorisation'
        });
      }
      this.showToast('Accès refusé : vous n’avez pas le droit d’effectuer un versement à la banque.', 'danger');
      return;
    }
    if (this._isSavingBankTransfer) return;

    const amount = AppModels.parseInteger(document.getElementById('bank-transfer-amount').value);
    const date = document.getElementById('bank-transfer-date').value;
    const bankName = document.getElementById('bank-transfer-bank').value.trim();
    const reference = document.getElementById('bank-transfer-reference').value.trim();
    const depositor = document.getElementById('bank-transfer-depositor').value.trim();
    const note = document.getElementById('bank-transfer-note').value.trim();

    if (amount <= 0) {
      this.showToast('Veuillez saisir un montant valide.', 'warning');
      return;
    }
    if (!bankName) {
      this.showToast('Veuillez indiquer la banque destinataire.', 'warning');
      return;
    }

    const summary = await this.getCaisseSummary();
    if (amount > summary.balance) {
      this.showToast(`Solde en caisse insuffisant (${AppModels.formatFCFA(summary.balance)}).`, 'warning');
      return;
    }

    const confirmed = await this.confirmDialog(
      `Confirmer le versement à la banque (${bankName}) d'un montant de ${AppModels.formatFCFA(amount)} ?`,
      'Confirmation de versement bancaire'
    );
    if (!confirmed) return;

    this._isSavingBankTransfer = true;
    try {
      const actor = this.getCurrentUser();
      const movement = {
        id: AppModels.generateId('cm'),
        type: 'VIREMENT_BANQUE',
        direction: 'OUT',
        date: date || new Date().toISOString().split('T')[0],
        amount,
        method: 'Versement Banque',
        category: 'Versement Banque',
        bank_name: bankName,
        reference: reference || `VIR-${Date.now().toString().slice(-6)}`,
        depositor: depositor || (actor ? actor.username : ''),
        description: note || `Versement espèces vers ${bankName}`,
        created_by: actor ? actor.username : 'système',
        created_at: new Date().toISOString()
      };

      await atelierDB.put('cash_movements', movement);
      await atelierDB.logAudit({
        username: actor ? actor.username : 'système',
        role: actor ? actor.role : '-',
        operation: 'VIREMENT_BANQUE',
        targetType: 'cash_movements',
        targetNumber: `${movement.reference} (${bankName} - ${AppModels.formatFCFA(amount)})`,
        result: 'SUCCÈS'
      });

      this.closeModal('modal-bank-transfer');
      this.showToast(`Versement de ${AppModels.formatFCFA(amount)} vers ${bankName} enregistré !`, 'success');
      await this.renderCurrentView();
    } catch (err) {
      console.error('Erreur versement bancaire:', err);
      this.showToast(err.message || 'Erreur lors de l’enregistrement du versement bancaire.', 'danger');
    } finally {
      this._isSavingBankTransfer = false;
    }
  },

  async deleteCashMovement(id) {
    if (!this.requireAdmin('SUPPRESSION_MOUVEMENT_CAISSE', 'cash_movements', id)) return;
    const movement = await atelierDB.getById('cash_movements', id);
    if (!movement) return;

    const ok = await this.confirmDialog(
      `Supprimer ce mouvement de caisse (${AppModels.formatFCFA(movement.amount)}) ?`,
      'Suppression mouvement de caisse'
    );
    if (!ok) return;

    await atelierDB.delete('cash_movements', id);
    if (movement.expense_id) {
      const exp = await atelierDB.getById('expenses', movement.expense_id);
      if (exp) await atelierDB.delete('expenses', movement.expense_id);
    }
    this.showToast('Mouvement de caisse supprimé.', 'info');
    await this.renderCurrentView();
  },

  /* ==========================================================================
     MODULE 6 : GESTION DES OUVRIERS & COUTURIERS
     ========================================================================== */
  async renderTailors() {
    const tailors = await atelierDB.getAll('tailors');
    const orders = await atelierDB.getAll('orders');

    const ordersCountByTailor = {};
    orders.forEach(o => {
      if (o.tailor_id && o.status !== 'LIVRE') {
        ordersCountByTailor[o.tailor_id] = (ordersCountByTailor[o.tailor_id] || 0) + 1;
      }
    });

    const container = document.getElementById('tailors-grid-container');
    container.innerHTML = '';

    if (tailors.length === 0) {
      container.innerHTML = `
        <div style="grid-column: 1/-1; text-align: center; padding: 40px; color: #64748b;">
          Aucun ouvrier enregistré pour le moment. Cliquez sur « + Nouvel Ouvrier » pour enregistrer votre équipe.
        </div>
      `;
      return;
    }

    tailors.forEach(t => {
      const activeCount = ordersCountByTailor[t.id] || 0;
      const card = document.createElement('div');
      card.className = 'tailor-card';
      card.innerHTML = `
        <div>
          <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 8px;">
            <h4 style="font-size: 16px; font-weight: 800; color: #1e1b4b; margin: 0;">${this._esc(t.full_name)}</h4>
            <span class="badge badge-info">${this._esc(t.specialty || 'Couturier')}</span>
          </div>
          ${t.phone ? `<div style="font-size: 13px; color: #475569; margin-bottom: 8px;">📞 ${this._esc(t.phone)}</div>` : ''}
          <div style="font-size: 13px; font-weight: 600; color: #334155; margin-top: 10px;">
            En cours : <span style="color: var(--accent); font-weight: 800;">${activeCount} tenue${activeCount > 1 ? 's' : ''}</span>
          </div>
        </div>

        <div style="display: flex; gap: 8px; justify-content: flex-end; margin-top: 16px; border-top: 1px solid #f1f5f9; padding-top: 12px;">
          <button type="button" class="btn btn-sm btn-secondary js-tailor-edit">✏️ Modifier</button>
          <button type="button" class="btn btn-sm btn-danger js-tailor-del">🗑️ Supprimer</button>
        </div>
      `;
      card.querySelector('.js-tailor-edit').addEventListener('click', () => this.editTailor(t.id));
      card.querySelector('.js-tailor-del').addEventListener('click', () => this.deleteTailor(t.id));
      container.appendChild(card);
    });
  },

  openNewTailorModal() {
    if (!this.hasPermission('tailors')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    document.getElementById('modal-tailor-title').textContent = 'Nouvel Ouvrier / Couturier';
    document.getElementById('tailor-id').value = '';
    document.getElementById('tailor-full-name').value = '';
    document.getElementById('tailor-specialty').value = '';
    document.getElementById('tailor-phone').value = '';
    this.openModal('modal-tailor');
  },

  async editTailor(id) {
    if (!this.hasPermission('tailors')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const t = await atelierDB.getById('tailors', id);
    if (!t) return;
    document.getElementById('modal-tailor-title').textContent = 'Modifier l’Ouvrier';
    document.getElementById('tailor-id').value = t.id;
    document.getElementById('tailor-full-name').value = t.full_name || '';
    document.getElementById('tailor-specialty').value = t.specialty || '';
    document.getElementById('tailor-phone').value = t.phone || '';
    this.openModal('modal-tailor');
  },

  async saveTailor(event) {
    event.preventDefault();
    if (!this.hasPermission('tailors')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const id = document.getElementById('tailor-id').value || AppModels.generateId('tai');
    const fullName = document.getElementById('tailor-full-name').value.trim();
    const specialty = document.getElementById('tailor-specialty').value.trim();
    const phone = document.getElementById('tailor-phone').value.trim();

    await atelierDB.put('tailors', { id, full_name: fullName, specialty, phone });
    this.closeModal('modal-tailor');
    this.showToast(`Ouvrier ${fullName} enregistré !`, 'success');
    await this.renderTailors();
  },

  async deleteTailor(id) {
    if (!this.hasPermission('tailors')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    if (confirm('Voulez-vous retirer cet ouvrier de l’équipe ?')) {
      await atelierDB.delete('tailors', id);
      this.showToast('Ouvrier retiré.', 'info');
      await this.renderTailors();
    }
  },

  /* ==========================================================================
     MODULE 7 : EXPORTS CSV (COMPTABILITÉ & TABLEURS EXCEL)
     ========================================================================== */
  async exportClientsCSV() {
    if (!this.hasPermission('clients')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const clients = await atelierDB.getAll('clients');
    const headers = ['ID', 'Nom Complet', 'Téléphone', 'Genre', 'Adresse', 'Date Inscription'];
    const rows = clients.map(c => [
      c.id,
      c.full_name,
      c.phone,
      c.gender,
      c.address || '',
      AppModels.formatDate(c.created_at)
    ]);
    AppModels.downloadCSV(headers, rows, `clients-atelierpro-${new Date().toISOString().split('T')[0]}.csv`);
    this.showToast('Fichier CSV Clients exporté !', 'success');
  },

  async exportOrdersCSV() {
    if (!this.hasPermission('orders')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const orders = await atelierDB.getAll('orders');
    const clients = await atelierDB.getAll('clients');
    const clientsMap = {};
    clients.forEach(c => clientsMap[c.id] = c.full_name);

    const headers = ['N° Commande', 'Client', 'Type Tenue', 'Dépôt', 'Essayage', 'Livraison', 'Statut'];
    const rows = orders.map(o => [
      o.order_number,
      clientsMap[o.client_id] || 'Inconnu',
      o.garment_type,
      AppModels.formatDate(o.deposit_date),
      AppModels.formatDate(o.fitting_date),
      AppModels.formatDate(o.delivery_date),
      o.status
    ]);
    AppModels.downloadCSV(headers, rows, `commandes-atelierpro-${new Date().toISOString().split('T')[0]}.csv`);
    this.showToast('Fichier CSV Commandes exporté !', 'success');
  },

  async exportInvoicesCSV() {
    if (!this.hasPermission('invoices')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const invoices = await atelierDB.getAll('invoices');
    const clients = await atelierDB.getAll('clients');
    const clientsMap = {};
    clients.forEach(c => clientsMap[c.id] = c.full_name);

    const headers = ['N° Facture', 'Client', 'Montant Total FCFA', 'Avance Reçue FCFA', 'Reste à Payer FCFA', 'Statut', 'Date Émission'];
    const rows = invoices.map(i => [
      i.invoice_number,
      clientsMap[i.client_id] || 'Inconnu',
      i.total_amount,
      i.advance_paid,
      i.balance_due,
      i.payment_status,
      AppModels.formatDate(i.issued_at)
    ]);
    AppModels.downloadCSV(headers, rows, `factures-atelierpro-${new Date().toISOString().split('T')[0]}.csv`);
    this.showToast('Fichier CSV Factures exporté !', 'success');
  },

  async exportExpensesCSV() {
    if (!this.hasPermission('invoices')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const expenses = await atelierDB.getAll('expenses');
    const headers = ['Date', 'Catégorie', 'Description', 'Montant FCFA'];
    const rows = expenses.map(e => [
      AppModels.formatDate(e.date),
      e.category,
      e.description,
      e.amount
    ]);
    AppModels.downloadCSV(headers, rows, `depenses-atelierpro-${new Date().toISOString().split('T')[0]}.csv`);
    this.showToast('Fichier CSV Dépenses exporté !', 'success');
  },

  async exportCaisseCSV() {
    if (!this.hasPermission('caisse')) {
      this.showToast('Accès refusé.', 'danger');
      return;
    }
    const { movements } = await this.getCaisseSummary();
    const sorted = [...movements].sort((a, b) => new Date(a.date || 0) - new Date(b.date || 0));
    const headers = ['Date', 'Type', 'Catégorie / Banque', 'Description', 'Référence', 'Mode', 'Entrée FCFA', 'Sortie FCFA', 'Opérateur'];
    const rows = sorted.map(m => [
      AppModels.formatDate(m.date),
      m.type,
      m.type === 'VIREMENT_BANQUE' ? (m.bank_name || 'Banque') : (m.category || '-'),
      m.description || '-',
      m.reference || '-',
      m.method || '-',
      m.direction === 'IN' ? m.amount : 0,
      m.direction === 'OUT' ? m.amount : 0,
      m.depositor || m.created_by || '-'
    ]);
    AppModels.downloadCSV(headers, rows, `caisse-atelierpro-${new Date().toISOString().split('T')[0]}.csv`);
    this.showToast('Fichier CSV Caisse exporté !', 'success');
  },

  /* ==========================================================================
     MODULE 8 : PARAMÈTRES, SAUVEGARDES & RESTAURATION
     ========================================================================== */
  updateSettingsVisibility() {
    const isSuper = this.isSuperAdmin();
    const canCreateUsers = isSuper || (this.isAdmin() && this.hasSuperiorPermission('create_users'));

    const workshopCard = document.getElementById('settings-workshop-card');
    if (workshopCard && workshopCard.style) {
      workshopCard.style.display = isSuper ? '' : 'none';
    }

    const importLabel = document.getElementById('settings-import-backup-label');
    if (importLabel && importLabel.style) {
      importLabel.style.display = isSuper ? '' : 'none';
    }

    const createForm = document.getElementById('create-user-form');
    if (createForm && createForm.style) {
      createForm.style.display = canCreateUsers ? '' : 'none';
    }

    const roleSelect = document.getElementById('new-user-role');
    const adminOpt = document.getElementById('new-user-role-admin-opt');
    const superOpt = document.getElementById('new-user-role-superadmin-opt');
    if (adminOpt) {
      adminOpt.disabled = !isSuper;
      if (adminOpt.style) adminOpt.style.display = isSuper ? '' : 'none';
    }
    if (superOpt) {
      superOpt.disabled = !isSuper;
      if (superOpt.style) superOpt.style.display = isSuper ? '' : 'none';
    }
    if (roleSelect && !isSuper) {
      roleSelect.value = 'user';
    }

    this.toggleNewUserPermsState();
  },

  toggleNewUserPermsState() {
    const roleEl = document.getElementById('new-user-role');
    const role = roleEl ? roleEl.value : 'user';
    const isSuper = this.isSuperAdmin();
    const elemGroup = document.getElementById('new-user-perms-group');
    const supGroup = document.getElementById('new-user-superior-perms-group');

    if (elemGroup && elemGroup.style) {
      elemGroup.style.display = role === 'user' ? '' : 'none';
    }
    if (supGroup && supGroup.style) {
      supGroup.style.display = (isSuper && role === 'admin') ? '' : 'none';
    }
  },

  async loadWorkshopSettings() {
    if (!this.isAdmin()) return;
    this.updateSettingsVisibility();
    const settings = await atelierDB.getAllSettings();
    if (this.isSuperAdmin()) {
      document.getElementById('setting-workshop-name').value = settings.workshop_name || '';
      document.getElementById('setting-workshop-slogan').value = settings.workshop_slogan || '';
      document.getElementById('setting-workshop-phone').value = settings.workshop_phone || '';
      document.getElementById('setting-workshop-address').value = settings.workshop_address || '';
      document.getElementById('setting-workshop-currency').value = settings.workshop_currency || 'FCFA';
      document.getElementById('setting-workshop-terms').value = settings.workshop_terms || '';
    }

    const urlElem = document.getElementById('setting-supabase-url');
    const keyElem = document.getElementById('setting-supabase-key');
    if (urlElem) urlElem.value = settings.supabase_url || '';
    if (keyElem) keyElem.value = settings.supabase_key || '';

    const creds = this.getCredentials();
    const userElem = document.getElementById('setting-login-username');
    if (userElem) userElem.value = creds.username || 'admin';
    this.renderUsersList();
  },

  async saveWorkshopSettings(event) {
    event.preventDefault();
    if (!this.requireSuperAdmin('MODIFICATION_PARAMETRES_ATELIER', 'settings', 'workshop')) return;
    await atelierDB.saveSetting('workshop_name', document.getElementById('setting-workshop-name').value.trim());
    await atelierDB.saveSetting('workshop_slogan', document.getElementById('setting-workshop-slogan').value.trim());
    await atelierDB.saveSetting('workshop_phone', document.getElementById('setting-workshop-phone').value.trim());
    await atelierDB.saveSetting('workshop_address', document.getElementById('setting-workshop-address').value.trim());
    await atelierDB.saveSetting('workshop_currency', document.getElementById('setting-workshop-currency').value.trim() || 'FCFA');
    await atelierDB.saveSetting('workshop_terms', document.getElementById('setting-workshop-terms').value.trim());

    this.showToast('Paramètres de l’atelier mis à jour !', 'success');
  },

  async saveCredentialsSettings(event) {
    event.preventDefault();
    if (!this.requireAdmin('MODIFICATION_IDENTIFIANTS_ADMIN', 'users', 'admin')) {
      return;
    }
    const username = document.getElementById('setting-login-username').value.trim();
    const pass = document.getElementById('setting-login-password').value;
    const confirmPass = document.getElementById('setting-login-password-confirm').value;

    if (!username || !pass) {
      this.showToast('Veuillez remplir le nom d’utilisateur et le mot de passe.', 'danger');
      return;
    }
    if (pass.length < this.MIN_PASSWORD_LENGTH) {
      this.showToast(`Le mot de passe doit contenir au moins ${this.MIN_PASSWORD_LENGTH} caractères.`, 'warning');
      return;
    }
    if (pass !== confirmPass) {
      this.showToast('Les mots de passe ne correspondent pas.', 'danger');
      return;
    }

    const users = this.getUsers();
    const current = this.getCurrentUser();
    const adminIdx = current ? users.findIndex(u => u.id === current.id && this.isAdminRole(u.role)) : -1;
    if (adminIdx !== -1) {
      if (users.some((u, i) => i !== adminIdx && u.username.toLowerCase() === username.toLowerCase())) {
        this.showToast('Cet identifiant est déjà utilisé.', 'danger');
        return;
      }
      try {
        const { hash, salt, algo, iterations } = await this.hashPassword(pass);
        users[adminIdx].username = username;
        users[adminIdx].passwordHash = hash;
        users[adminIdx].passwordSalt = salt;
        users[adminIdx].hashAlgo = algo;
        users[adminIdx].hashIterations = iterations;
        delete users[adminIdx].password;
        this.saveUsers(users);
        if (current && current.id === users[adminIdx].id) {
          sessionStorage.setItem('ogo_current_user', JSON.stringify({
            id: users[adminIdx].id,
            username: users[adminIdx].username,
            role: users[adminIdx].role,
            permissions: users[adminIdx].permissions || []
          }));
          this.applyUserPermissions();
        }
      } catch (err) {
        console.error('Erreur mise à jour identifiants:', err);
        this.showToast(err.message || 'Impossible de mettre à jour le mot de passe.', 'danger');
        return;
      }
    }
    localStorage.removeItem('manfera_credentials');
    document.getElementById('setting-login-password').value = '';
    document.getElementById('setting-login-password-confirm').value = '';
    this.showToast('Identifiants mis à jour !', 'success');
    this.renderUsersList();
  },

  async createUser(event) {
    event.preventDefault();
    const isSuper = this.isSuperAdmin();
    if (!isSuper && !(this.isAdmin() && this.hasSuperiorPermission('create_users'))) {
      const actor = this.getCurrentUser();
      if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
        atelierDB.logAudit({
          username: actor ? actor.username : 'anonyme',
          role: actor ? actor.role : 'aucun',
          operation: 'CRÉATION_UTILISATEUR',
          targetType: 'users',
          targetNumber: '-',
          result: 'REFUSÉ',
          details: 'Droit supérieur de création de comptes requis'
        });
      }
      this.showToast('Accès refusé : seul le Super Admin ou un administrateur habilité peut créer des comptes.', 'warning');
      return;
    }
    const fullNameEl = document.getElementById('new-user-fullname');
    const fullName = fullNameEl ? fullNameEl.value.trim() : '';
    const username = document.getElementById('new-user-username').value.trim();
    const password = document.getElementById('new-user-password').value;
    const roleSelect = document.getElementById('new-user-role');
    const requestedRole = roleSelect ? roleSelect.value : 'user';

    if (!isSuper && requestedRole !== 'user') {
      this.showToast('Seul le Super Admin peut créer un compte Administrateur ou Super Admin.', 'warning');
      return;
    }
    const role = (isSuper && (requestedRole === 'admin' || requestedRole === 'super_admin')) ? requestedRole : 'user';

    if (!username || !password) {
      this.showToast('Veuillez saisir un nom d’utilisateur et un mot de passe.', 'warning');
      return;
    }
    if (password.length < this.MIN_PASSWORD_LENGTH) {
      this.showToast(`Le mot de passe doit contenir au moins ${this.MIN_PASSWORD_LENGTH} caractères.`, 'warning');
      return;
    }

    const users = this.getUsers();
    if (users.some(u => u.username.toLowerCase() === username.toLowerCase())) {
      this.showToast('Ce nom d’utilisateur existe déjà.', 'danger');
      return;
    }

    let permissions = [];
    if (role === 'super_admin') {
      permissions = [...this.ADMIN_BASE_PERMS, ...this.SUPERIOR_PERMS];
    } else if (role === 'admin') {
      permissions = [...this.ADMIN_BASE_PERMS];
      document.querySelectorAll('.new-user-superior-perm:checked').forEach(cb => {
        if (this.SUPERIOR_PERMS.includes(cb.value) && !permissions.includes(cb.value)) {
          permissions.push(cb.value);
        }
      });
    } else {
      document.querySelectorAll('.new-user-perm:checked').forEach(cb => {
        if (this.ELEMENTARY_PERMS.includes(cb.value) && !permissions.includes(cb.value)) {
          permissions.push(cb.value);
        }
      });
    }

    let hashed;
    try {
      hashed = await this.hashPassword(password);
    } catch (err) {
      console.error('Erreur création utilisateur:', err);
      this.showToast(err.message || 'Impossible de sécuriser le mot de passe.', 'danger');
      return;
    }
    const { hash, salt, algo, iterations } = hashed;
    users.push({
      id: 'u_' + Date.now(),
      fullName: fullName || username,
      username,
      passwordHash: hash,
      passwordSalt: salt,
      hashAlgo: algo,
      hashIterations: iterations,
      role,
      active: true,
      permissions,
      createdAt: new Date().toISOString()
    });
    this.saveUsers(users);
    const actor = this.getCurrentUser();
    if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
      atelierDB.logAudit({
        username: actor ? actor.username : 'admin',
        role: actor ? actor.role : 'admin',
        operation: 'CRÉATION_COMPTE',
        targetType: 'users',
        targetNumber: `${username} (${role})`,
        result: 'SUCCÈS'
      });
    }
    if (event.target && typeof event.target.reset === 'function') {
      event.target.reset();
    }
    this.updateSettingsVisibility();
    this.renderUsersList();
    const roleLabel = role === 'super_admin' ? 'Super Admin' : (role === 'admin' ? 'Administrateur' : 'Utilisateur');
    this.showToast(`${roleLabel} "${username}" créé avec succès !`, 'success');
  },

  viewUser(userId) {
    if (!this.requireAdmin('CONSULTATION_UTILISATEUR', 'users', userId)) return;
    const u = this.getUsers().find(x => x.id === userId);
    if (!u) return;
    const createdStr = u.createdAt ? new Date(u.createdAt).toLocaleDateString('fr-FR') : 'Non disponible';
    const permLabels = {
      dashboard: 'Tableau de bord',
      clients: 'Fiches Clients',
      measurements: 'Carnet de Mesures',
      orders: 'Commandes',
      invoices: 'Factures & Dépenses',
      pay_invoices: 'Solder une facture',
      manage_invoices: 'Modifier / supprimer une facture',
      caisse: 'Module Caisse',
      bank_transfer: 'Versement / Virement à la banque',
      tailors: 'Équipe & Ouvriers',
      settings: 'Paramètres',
      create_users: 'Créer des comptes et donner des droits élémentaires (Droit supérieur)'
    };
    let roleLabel = 'Utilisateur';
    let permsStr = ((u.permissions || []).map(p => permLabels[p] || p).join(', ') || 'Aucun');
    if (u.role === 'super_admin') {
      roleLabel = 'Super Admin';
      permsStr = 'Accès complet à toutes les fonctionnalités (Super Admin)';
    } else if (u.role === 'admin') {
      roleLabel = 'Administrateur';
      const supPerms = (u.permissions || []).filter(p => this.SUPERIOR_PERMS.includes(p)).map(p => permLabels[p] || p);
      permsStr = 'Droits administrateur atelier' + (supPerms.length > 0 ? ` + Droits supérieurs : ${supPerms.join(', ')}` : ' (sans droit supérieur)');
    }
    alert(
      `Détails du compte :\n` +
      `• Nom & Prénom : ${u.fullName || u.username}\n` +
      `• Identifiant : ${u.username}\n` +
      `• Rôle : ${roleLabel}\n` +
      `• Statut : ${u.active !== false ? 'Actif' : 'Inactif'}\n` +
      `• Date de création : ${createdStr}\n` +
      `• Droits : ${permsStr}`
    );
  },

  resetUserPassword(userId) {
    if (!this.requireSuperAdmin('REINITIALISATION_MOT_DE_PASSE', 'users', userId)) return;
    const users = this.getUsers();
    const target = users.find(u => u.id === userId);
    if (!target) return;

    document.getElementById('reset-pass-user-id').value = target.id;
    document.getElementById('reset-pass-username-badge').textContent = target.username;
    document.getElementById('reset-pass-new').value = '';
    document.getElementById('reset-pass-confirm').value = '';
    const errEl = document.getElementById('reset-pass-error');
    if (errEl) {
      errEl.textContent = '';
      errEl.style.display = 'none';
    }
    this.openModal('modal-reset-user-password');
    const newEl = document.getElementById('reset-pass-new');
    if (newEl && typeof newEl.focus === 'function') setTimeout(() => newEl.focus(), 30);
  },

  async submitResetUserPassword(event) {
    event.preventDefault();
    if (!this.requireSuperAdmin('REINITIALISATION_MOT_DE_PASSE', 'users', '-')) return;
    const userId = document.getElementById('reset-pass-user-id').value;
    const newPass = document.getElementById('reset-pass-new').value;
    const confirmPass = document.getElementById('reset-pass-confirm').value;
    const errEl = document.getElementById('reset-pass-error');
    const showErr = (msg) => {
      if (errEl) {
        errEl.textContent = msg;
        errEl.style.display = 'block';
      } else {
        this.showToast(msg, 'warning');
      }
    };

    const users = this.getUsers();
    const target = users.find(u => u.id === userId);
    if (!target) return;

    if (!newPass || newPass.trim().length < this.MIN_PASSWORD_LENGTH) {
      showErr(`Le mot de passe doit contenir au moins ${this.MIN_PASSWORD_LENGTH} caractères.`);
      return;
    }
    if (newPass !== confirmPass) {
      showErr('Les mots de passe ne correspondent pas.');
      return;
    }

    const confirmed = await this.confirmDialog(
      `Confirmer la réinitialisation du mot de passe pour "${target.username}" ?`,
      'Réinitialisation du mot de passe'
    );
    if (!confirmed) return;

    try {
      const { hash, salt, algo, iterations } = await this.hashPassword(newPass);
      target.passwordHash = hash;
      target.passwordSalt = salt;
      target.hashAlgo = algo;
      target.hashIterations = iterations;
      delete target.password;
      this.saveUsers(users);
    } catch (err) {
      console.error('Erreur réinitialisation mot de passe:', err);
      showErr(err.message || 'Impossible de réinitialiser le mot de passe.');
      return;
    }
    const actor = this.getCurrentUser();
    if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
      atelierDB.logAudit({
        username: actor ? actor.username : 'super_admin',
        role: actor ? actor.role : 'super_admin',
        operation: 'REINITIALISATION_MDP',
        targetType: 'users',
        targetNumber: target.username,
        result: 'SUCCÈS'
      });
    }
    document.getElementById('reset-pass-new').value = '';
    document.getElementById('reset-pass-confirm').value = '';
    this.closeModal('modal-reset-user-password');
    this.showToast(`Mot de passe réinitialisé pour "${target.username}".`, 'success');
  },

  toggleEditUserPermsState() {
    const roleEl = document.getElementById('edit-user-role');
    const role = roleEl ? roleEl.value : 'user';
    const isSuper = this.isSuperAdmin();
    const elemGroup = document.getElementById('edit-user-perms-group');
    const supGroup = document.getElementById('edit-user-superior-perms-group');

    const isAdmRole = this.isAdminRole(role);
    document.querySelectorAll('.edit-user-perm').forEach(cb => {
      cb.disabled = isAdmRole;
      if (isAdmRole) cb.checked = true;
    });
    if (elemGroup && elemGroup.style) {
      elemGroup.style.display = role === 'user' ? '' : 'none';
    }
    if (supGroup && supGroup.style) {
      supGroup.style.display = (isSuper && role === 'admin') ? '' : 'none';
    }
  },

  editUser(userId) {
    if (!this.requireAdmin('MODIFICATION_UTILISATEUR', 'users', userId)) {
      return;
    }
    const isSuper = this.isSuperAdmin();
    const users = this.getUsers();
    const target = users.find(u => u.id === userId);
    if (!target) return;

    if (!isSuper && target.role !== 'user') {
      this.showToast('Seul le Super Admin peut modifier un compte Administrateur ou Super Admin.', 'warning');
      return;
    }

    document.getElementById('edit-user-id').value = target.id;
    document.getElementById('edit-user-fullname').value = target.fullName || target.username;
    document.getElementById('edit-user-username').value = target.username;

    const roleEl = document.getElementById('edit-user-role');
    const adminOpt = document.getElementById('edit-user-role-admin-opt');
    const superOpt = document.getElementById('edit-user-role-superadmin-opt');
    if (adminOpt) {
      adminOpt.disabled = !isSuper;
      if (adminOpt.style) adminOpt.style.display = isSuper ? '' : 'none';
    }
    if (superOpt) {
      superOpt.disabled = !isSuper;
      if (superOpt.style) superOpt.style.display = isSuper ? '' : 'none';
    }
    if (roleEl) {
      roleEl.value = target.role || 'user';
      roleEl.disabled = !isSuper;
    }

    const perms = Array.isArray(target.permissions) ? target.permissions : [];
    document.querySelectorAll('.edit-user-perm').forEach(cb => {
      cb.checked = this.isAdminRole(target.role) || perms.includes(cb.value);
    });
    document.querySelectorAll('.edit-user-superior-perm').forEach(cb => {
      cb.checked = target.role === 'super_admin' || (target.role === 'admin' && perms.includes(cb.value));
    });
    this.toggleEditUserPermsState();
    this.openModal('modal-edit-user');
  },

  saveEditedUser(event) {
    event.preventDefault();
    if (!this.requireAdmin('MODIFICATION_UTILISATEUR', 'users', '-')) {
      return;
    }
    const isSuper = this.isSuperAdmin();
    const userId = document.getElementById('edit-user-id').value;
    const users = this.getUsers();
    const idx = users.findIndex(u => u.id === userId);
    if (idx === -1) return;
    const target = users[idx];

    if (!isSuper && target.role !== 'user') {
      this.showToast('Seul le Super Admin peut modifier un compte Administrateur ou Super Admin.', 'warning');
      return;
    }

    const fullName = document.getElementById('edit-user-fullname').value.trim();
    const username = document.getElementById('edit-user-username').value.trim();
    const roleVal = document.getElementById('edit-user-role').value;
    const newRole = isSuper && (roleVal === 'admin' || roleVal === 'super_admin') ? roleVal : 'user';

    if (!isSuper && roleVal !== 'user') {
      this.showToast('Seul le Super Admin peut attribuer un rôle administrateur.', 'warning');
      return;
    }
    if (!username) {
      this.showToast('L’identifiant de connexion ne peut pas être vide.', 'warning');
      return;
    }
    if (users.some(u => u.id !== userId && u.username.toLowerCase() === username.toLowerCase())) {
      this.showToast('Cet identifiant est déjà utilisé.', 'danger');
      return;
    }
    if (target.role === 'super_admin' && newRole !== 'super_admin') {
      const activeSuperAdmins = users.filter(u => u.role === 'super_admin' && u.active !== false);
      if (activeSuperAdmins.length <= 1 && target.active !== false) {
        this.showToast('Impossible de rétrograder le dernier Super Admin actif.', 'danger');
        return;
      }
    }

    target.fullName = fullName || username;
    target.username = username;
    target.role = newRole;

    if (newRole === 'super_admin') {
      target.permissions = [...this.ADMIN_BASE_PERMS, ...this.SUPERIOR_PERMS];
    } else if (newRole === 'admin') {
      const supPerms = [];
      document.querySelectorAll('.edit-user-superior-perm:checked').forEach(cb => {
        if (this.SUPERIOR_PERMS.includes(cb.value)) supPerms.push(cb.value);
      });
      target.permissions = [...this.ADMIN_BASE_PERMS, ...supPerms];
    } else {
      const selectedPerms = [];
      document.querySelectorAll('.edit-user-perm:checked').forEach(cb => {
        if (this.ELEMENTARY_PERMS.includes(cb.value)) {
          selectedPerms.push(cb.value);
        }
      });
      target.permissions = selectedPerms;
    }

    this.saveUsers(users);
    const actor = this.getCurrentUser();
    if (typeof atelierDB !== 'undefined' && atelierDB.logAudit) {
      atelierDB.logAudit({
        username: actor ? actor.username : 'admin',
        role: actor ? actor.role : 'admin',
        operation: 'MODIFICATION_COMPTE',
        targetType: 'users',
        targetNumber: `${target.username} (${target.role})`,
        result: 'SUCCÈS'
      });
    }
    this.closeModal('modal-edit-user');
    this.renderUsersList();
    this.showToast(`Compte "${target.username}" mis à jour !`, 'success');
  },

  async toggleUserActive(userId) {
    if (!this.requireAdmin('ACTIVATION_COMPTE', 'users', userId)) {
      return;
    }
    const isSuper = this.isSuperAdmin();
    const users = this.getUsers();
    const target = users.find(u => u.id === userId);
    if (!target) return;

    if (!isSuper && target.role !== 'user') {
      this.showToast('Seul le Super Admin peut activer ou désactiver un compte Administrateur ou Super Admin.', 'warning');
      return;
    }

    const willDeactivate = target.active !== false;
    if (willDeactivate && target.role === 'super_admin') {
      const activeSuperAdmins = users.filter(u => u.role === 'super_admin' && u.active !== false);
      if (activeSuperAdmins.length <= 1) {
        this.showToast('Impossible de désactiver le dernier Super Admin actif.', 'danger');
        return;
      }
    }
    if (willDeactivate && this.isAdminRole(target.role)) {
      const ok = await this.confirmDialog(
        `Voulez-vous vraiment désactiver le compte "${target.username}" ?`,
        'Confirmation'
      );
      if (!ok) return;
    }

    target.active = !willDeactivate;
    this.saveUsers(users);
    this.renderUsersList();
    this.showToast(
      `Compte "${target.username}" ${target.active ? 'réactivé' : 'désactivé'}.`,
      target.active ? 'success' : 'warning'
    );
  },

  async deleteUser(userId) {
    if (!this.requireSuperAdmin('SUPPRESSION_UTILISATEUR', 'users', userId)) {
      return;
    }
    const users = this.getUsers();
    const target = users.find(u => u.id === userId);
    if (!target) return;

    if (target.role === 'super_admin') {
      const activeSuperAdmins = users.filter(u => u.role === 'super_admin' && u.active !== false);
      if (activeSuperAdmins.length <= 1 && target.active !== false) {
        this.showToast('Impossible de supprimer le dernier Super Admin actif.', 'danger');
        return;
      }
    }
    const current = this.getCurrentUser();
    if (current && current.id === target.id) {
      this.showToast('Vous ne pouvez pas supprimer votre propre compte connecté.', 'danger');
      return;
    }

    const ok = await this.confirmDialog(
      `Supprimer définitivement le compte "${target.username}" ?`,
      'Confirmation de suppression'
    );
    if (!ok) return;

    this.saveUsers(users.filter(u => u.id !== userId));
    this.renderUsersList();
    this.showToast(`Compte "${target.username}" supprimé.`, 'info');
  },

  renderUsersList() {
    const tbody = document.getElementById('users-list-tbody');
    if (!tbody) return;
    if (!this.isAdmin()) {
      tbody.innerHTML = '';
      return;
    }
    const isSuper = this.isSuperAdmin();
    const users = this.getUsers();

    tbody.innerHTML = '';
    users.forEach(u => {
      const isTargetSuper = u.role === 'super_admin';
      const isTargetAdm = u.role === 'admin';
      const isActive = u.active !== false;
      const statusBadge = isActive
        ? '<span class="badge badge-success">Actif</span>'
        : '<span class="badge" style="background:#fee2e2; color:#991b1b;">Inactif</span>';
      const createdDate = u.createdAt ? new Date(u.createdAt).toLocaleDateString('fr-FR') : '-';

      let roleBadge = '👤 Utilisateur';
      if (isTargetSuper) {
        roleBadge = '<span class="badge" style="background:#ede9fe; color:#5b21b6;">⭐ Super Admin</span>';
      } else if (isTargetAdm) {
        const hasCreateSup = Array.isArray(u.permissions) && u.permissions.includes('create_users');
        roleBadge = '<span class="badge" style="background:#fef3c7; color:#92400e;">👑 Administrateur</span>' +
          (hasCreateSup ? ' <span class="badge badge-info" style="font-size:10px;">+ Création comptes</span>' : '');
      }

      let actionsHtml = '<button type="button" class="btn btn-sm btn-secondary js-user-view" style="margin-right: 4px;">Consulter</button>';
      if (isSuper) {
        actionsHtml += `
          <button type="button" class="btn btn-sm btn-secondary js-user-edit" style="margin-right: 4px;">Modifier</button>
          <button type="button" class="btn btn-sm btn-secondary js-user-reset" style="margin-right: 4px;">Mot de passe</button>
          <button type="button" class="btn btn-sm btn-secondary js-user-toggle" style="margin-right: 4px;">${isActive ? 'Désactiver' : 'Réactiver'}</button>
          <button type="button" class="btn btn-sm btn-danger js-user-delete">Supprimer</button>
        `;
      } else if (u.role === 'user') {
        actionsHtml += `
          <button type="button" class="btn btn-sm btn-secondary js-user-edit" style="margin-right: 4px;">Droits</button>
          <button type="button" class="btn btn-sm btn-secondary js-user-toggle">${isActive ? 'Désactiver' : 'Réactiver'}</button>
        `;
      }

      const tr = document.createElement('tr');
      if (!isActive) tr.style.opacity = '0.65';
      tr.innerHTML = `
        <td><strong>${this._esc(u.fullName || u.username)}</strong></td>
        <td><code>${this._esc(u.username)}</code></td>
        <td>${roleBadge}</td>
        <td>${statusBadge}</td>
        <td style="font-size:12px; color:#64748b;">${this._esc(createdDate)}</td>
        <td style="text-align:right; white-space: nowrap;">
          ${actionsHtml}
        </td>
      `;
      tr.querySelector('.js-user-view').addEventListener('click', () => this.viewUser(u.id));
      const editBtn = tr.querySelector('.js-user-edit');
      if (editBtn) editBtn.addEventListener('click', () => this.editUser(u.id));
      const resetBtn = tr.querySelector('.js-user-reset');
      if (resetBtn) resetBtn.addEventListener('click', () => this.resetUserPassword(u.id));
      const toggleBtn = tr.querySelector('.js-user-toggle');
      if (toggleBtn) toggleBtn.addEventListener('click', () => this.toggleUserActive(u.id));
      const delBtn = tr.querySelector('.js-user-delete');
      if (delBtn) delBtn.addEventListener('click', () => this.deleteUser(u.id));
      tbody.appendChild(tr);
    });
  },

  async saveCloudSyncSettings() {
    if (!this.requireAdmin('MODIFICATION_CLOUD_SYNC', 'settings', 'supabase')) return;
    const url = document.getElementById('setting-supabase-url')?.value.trim();
    const key = document.getElementById('setting-supabase-key')?.value.trim();
    if (url && !/^https:\/\/[a-zA-Z0-9.-]+/.test(url)) {
      this.showToast('URL Supabase invalide (HTTPS requis).', 'warning');
      return;
    }
    await atelierDB.saveSetting('supabase_url', url);
    await atelierDB.saveSetting('supabase_key', key);
    this.showToast('Paramètres Cloud Sync sauvegardés !', 'success');
  },

  async exportDataBackup() {
    if (!this.requireAdmin('EXPORT_SAUVEGARDE', 'system', 'backup')) return;
    try {
      const data = await atelierDB.exportData();
      const jsonStr = JSON.stringify(data, null, 2);
      const blob = new Blob([jsonStr], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      const dateStr = new Date().toISOString().split('T')[0];
      a.href = url;
      a.download = `sauvegarde-atelierpro-${dateStr}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      this.showToast('Sauvegarde JSON téléchargée avec succès !', 'success');
    } catch (err) {
      console.error(err);
      this.showToast('Erreur lors de l’export des données.', 'danger');
    }
  },

  async importDataBackup(event) {
    if (!this.requireSuperAdmin('IMPORT_SAUVEGARDE', 'system', 'backup')) {
      event.target.value = '';
      return;
    }
    const file = event.target.files[0];
    if (!file) return;

    if (!file.name.toLowerCase().endsWith('.json') && file.type !== 'application/json') {
      this.showToast('Veuillez sélectionner un fichier .json valide.', 'danger');
      event.target.value = '';
      return;
    }
    if (file.size > 10 * 1024 * 1024) {
      this.showToast('Fichier de sauvegarde trop volumineux (max 10 Mo).', 'danger');
      event.target.value = '';
      return;
    }

    const reader = new FileReader();
    reader.onload = async (e) => {
      try {
        const json = JSON.parse(e.target.result);
        await atelierDB.importData(json);
        if (!Array.isArray(json.cash_movements)) {
          localStorage.removeItem('atelierpro_cash_migrated_v1');
          await this.syncLegacyCashMovementsIfNeeded();
        }
        const actor = this.getCurrentUser();
        await atelierDB.logAudit({
          username: actor ? actor.username : 'admin',
          role: actor ? actor.role : 'admin',
          operation: 'IMPORT_SAUVEGARDE',
          targetType: 'system',
          targetNumber: file.name,
          result: 'SUCCÈS'
        });
        this.showToast('Sauvegarde restaurée avec succès !', 'success');
        await this.renderCurrentView();
      } catch (err) {
        console.error(err);
        this.showToast(err.message || 'Fichier de sauvegarde invalide ou corrompu.', 'danger');
      }
    };
    reader.readAsText(file);
    event.target.value = '';
  },

  async reloadDemoData() {
    this.showToast('L’option de rechargement des données de démonstration est indisponible.', 'warning');
    return false;
  }
};

window.App = App;

// Initialisation PWA & Statut réseau sécurisée
function updateOnlineStatus() {
  const badge = document.getElementById('connection-status-badge');
  if (!badge || typeof document.createElement !== 'function') return;
  const isOnline = typeof navigator !== 'undefined' && navigator.onLine;
  badge.className = isOnline ? 'offline-badge' : 'offline-badge offline';
  badge.innerHTML = '';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const text = document.createElement('span');
  text.className = 'status-text';
  text.textContent = isOnline ? 'Connecté (Sync)' : 'Hors-ligne (Actif)';
  badge.appendChild(dot);
  badge.appendChild(text);
}

const isElectronOrFile = (typeof window !== 'undefined' && (window.electronAPI?.isElectron || window.location?.protocol === 'file:'));
if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
  if (isElectronOrFile) {
    navigator.serviceWorker.getRegistrations()
      .then(regs => regs.forEach(r => r.unregister()))
      .catch(() => {});
  } else {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('./service-worker.js')
        .then(reg => console.log('AtelierPro Service Worker actif:', reg.scope))
        .catch(err => console.warn('Service Worker non disponible:', err));
    });
  }
}

window.addEventListener('online', updateOnlineStatus);
window.addEventListener('offline', updateOnlineStatus);
updateOnlineStatus();

// Démarrage avec vérification du login
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => App.startApp());
} else {
  App.startApp();
}
