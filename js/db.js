/**
 * AtelierPro - Gestionnaire de Données Hybride (IndexedDB + LocalStorage Fallback)
 * Architecture Ultra-Résistante : Ne bloque jamais l'interface utilisateur,
 * fonctionne immédiatement à 100% même en navigation privée ou si IndexedDB est restreint.
 */

const DB_NAME = 'AtelierProDB';
const DB_VERSION = 4;
const STORAGE_PREFIX = 'atelierpro_';
const ALLOWED_STORES = new Set(['clients', 'measurements', 'orders', 'invoices', 'tailors', 'expenses', 'cash_movements', 'audit_logs']);
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

class HybridDatabase {
  constructor() {
    this.memoryStore = {
      clients: [],
      measurements: [],
      orders: [],
      invoices: [],
      tailors: [],
      expenses: [],
      cash_movements: [],
      audit_logs: [],
      settings: {}
    };
    this._authGuard = null;
    this.useIndexedDB = false;
    this.idb = null;
    
    // 1. Chargement synchrone immédiat depuis localStorage (0 milliseconde d'attente !)
    this.loadFromLocalStorage();

    // 2. Initialisation uniquement des paramètres indispensables (sans aucune donnée de démonstration)
    this.ensureEssentialSettings();

    // 3. Tentative de connexion non-bloquante à IndexedDB
    this.isReady = this.initIndexedDB();
  }

  _sanitizeValue(val) {
    if (val === null || val === undefined) return val;
    if (Array.isArray(val)) {
      return val.map(v => this._sanitizeValue(v));
    }
    if (typeof val === 'object') {
      const clean = {};
      for (const key of Object.keys(val)) {
        if (DANGEROUS_KEYS.has(key)) continue;
        clean[key] = this._sanitizeValue(val[key]);
      }
      return clean;
    }
    return val;
  }

  _assertValidStore(storeName) {
    if (!ALLOWED_STORES.has(storeName)) {
      throw new Error(`Store non autorisé : ${String(storeName)}`);
    }
  }

  // Chargement synchrone depuis localStorage
  loadFromLocalStorage() {
    const stores = ['clients', 'measurements', 'orders', 'invoices', 'tailors', 'expenses', 'cash_movements', 'audit_logs'];
    stores.forEach(s => {
      try {
        const raw = localStorage.getItem(STORAGE_PREFIX + s);
        if (raw) {
          const parsed = JSON.parse(raw);
          this.memoryStore[s] = Array.isArray(parsed) ? this._sanitizeValue(parsed) : [];
        }
      } catch (e) {
        console.warn(`Lecture localStorage [${s}] impossible:`, e);
      }
    });

    try {
      const rawSettings = localStorage.getItem(STORAGE_PREFIX + 'settings');
      if (rawSettings) {
        const parsedSettings = JSON.parse(rawSettings);
        if (parsedSettings && typeof parsedSettings === 'object' && !Array.isArray(parsedSettings)) {
          this.memoryStore.settings = this._sanitizeValue(parsedSettings);
        }
      }
    } catch (e) {}
  }

  // Sauvegarde synchrone vers localStorage
  persistStore(storeName) {
    try {
      if (storeName === 'settings') {
        localStorage.setItem(STORAGE_PREFIX + 'settings', JSON.stringify(this.memoryStore.settings));
      } else {
        localStorage.setItem(STORAGE_PREFIX + storeName, JSON.stringify(this.memoryStore[storeName] || []));
      }
    } catch (e) {
      console.warn(`Écriture localStorage [${storeName}] impossible:`, e);
    }
  }

  // Tentative non-bloquante avec timeout de sécurité de 800ms
  async initIndexedDB() {
    if (typeof indexedDB === 'undefined') {
      console.log('IndexedDB non supporté, utilisation du moteur LocalStorage haute vitesse.');
      return false;
    }

    return new Promise((resolve) => {
      const timeout = setTimeout(() => {
        console.log('IndexedDB timeout dépassé (>800ms), fallback actif sur LocalStorage.');
        resolve(false);
      }, 800);

      try {
        const request = indexedDB.open(DB_NAME, DB_VERSION);

        request.onupgradeneeded = (event) => {
          const db = event.target.result;
          ['clients', 'measurements', 'orders', 'invoices', 'tailors', 'expenses', 'cash_movements', 'audit_logs'].forEach(name => {
            if (!db.objectStoreNames.contains(name)) {
              db.createObjectStore(name, { keyPath: 'id' });
            }
          });
          if (!db.objectStoreNames.contains('settings')) {
            db.createObjectStore('settings', { keyPath: 'key' });
          }
        };

        request.onsuccess = async (event) => {
          clearTimeout(timeout);
          this.idb = event.target.result;
          this.useIndexedDB = true;
          console.log('IndexedDB connecté avec succès ! Synchronisation en arrière-plan...');
          await this.syncMemoryToIDB();
          resolve(true);
        };

        request.onerror = (e) => {
          clearTimeout(timeout);
          console.warn('IndexedDB inaccessible, poursuite en LocalStorage sécurisé.', e);
          resolve(false);
        };

        request.onblocked = () => {
          clearTimeout(timeout);
          console.warn('IndexedDB bloqué par un autre onglet, poursuite en LocalStorage.');
          resolve(false);
        };
      } catch (err) {
        clearTimeout(timeout);
        console.warn('Exception IndexedDB, fallback LocalStorage.', err);
        resolve(false);
      }
    });
  }

  // Synchronisation miroir vers IndexedDB
  async syncMemoryToIDB() {
    if (!this.idb) return;
    try {
      const stores = ['clients', 'measurements', 'orders', 'invoices', 'tailors', 'expenses', 'cash_movements'];
      for (const s of stores) {
        const tx = this.idb.transaction(s, 'readwrite');
        const os = tx.objectStore(s);
        for (const item of this.memoryStore[s]) {
          os.put(item);
        }
      }
      const stx = this.idb.transaction('settings', 'readwrite');
      const sos = stx.objectStore('settings');
      for (const [k, v] of Object.entries(this.memoryStore.settings)) {
        sos.put({ key: k, value: v, updated_at: new Date().toISOString() });
      }
    } catch (e) {
      console.warn('Erreur synchronisation mémoire -> IndexedDB:', e);
    }
  }

  // API Générique (Résolution immédiate garantie)
  async getAll(storeName) {
    this._assertValidStore(storeName);
    const list = this.memoryStore[storeName] || [];
    return [...list];
  }

  async getById(storeName, id) {
    this._assertValidStore(storeName);
    const list = this.memoryStore[storeName] || [];
    return list.find(item => item.id === id) || null;
  }

  async getByIndex(storeName, indexName, value) {
    this._assertValidStore(storeName);
    if (DANGEROUS_KEYS.has(indexName)) return [];
    const list = this.memoryStore[storeName] || [];
    return list.filter(item => item[indexName] === value);
  }

  setAuthGuard(guardFn) {
    this._authGuard = guardFn;
  }

  _checkAdminAccess(operation, storeName, targetId) {
    if (typeof this._authGuard === 'function') {
      const check = this._authGuard(operation, storeName, targetId);
      if (!check || !check.allowed) {
        const reason = (check && check.message) || 'Accès réservé aux administrateurs. Veuillez contacter votre administrateur pour effectuer cette opération.';
        this.logAudit({
          username: (check && check.username) || 'inconnu',
          role: (check && check.role) || 'inconnu',
          operation,
          targetType: storeName,
          targetNumber: targetId || '-',
          result: 'REFUSÉ',
          details: 'Tentative non autorisée bloquée par la couche données'
        });
        throw new Error(reason);
      }
      return check;
    }
    return { allowed: true };
  }

  async logAudit({ username, role, operation, targetType, targetNumber, result, details = '' }) {
    const entry = {
      id: 'audit_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
      username: username || 'système',
      role: role || '-',
      operation: operation || '-',
      targetType: targetType || '-',
      targetNumber: targetNumber || '-',
      timestamp: new Date().toISOString(),
      result: result || 'SUCCÈS',
      details
    };
    if (!this.memoryStore.audit_logs) this.memoryStore.audit_logs = [];
    this.memoryStore.audit_logs.unshift(entry);
    if (this.memoryStore.audit_logs.length > 500) {
      this.memoryStore.audit_logs = this.memoryStore.audit_logs.slice(0, 500);
    }
    this.persistStore('audit_logs');
    if (this.useIndexedDB && this.idb) {
      try {
        const tx = this.idb.transaction('audit_logs', 'readwrite');
        tx.objectStore('audit_logs').put(entry);
      } catch (e) {}
    }
    return entry;
  }

  async put(storeName, item, options = {}) {
    this._assertValidStore(storeName);
    if (storeName === 'audit_logs') {
      throw new Error('Les journaux d\'audit sont protégés contre la modification directe.');
    }
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error('Objet invalide pour la sauvegarde.');
    }
    const cleanItem = this._sanitizeValue(item);
    if (!cleanItem.id) cleanItem.id = 'id_' + Date.now();
    if (!this.memoryStore[storeName]) this.memoryStore[storeName] = [];
    
    const idx = this.memoryStore[storeName].findIndex(x => x.id === cleanItem.id);
    if (idx >= 0 && (storeName === 'orders' || storeName === 'invoices')) {
      const op = (storeName === 'invoices' && options && options.isPayment) ? 'ENCAISSEMENT' : 'MODIFICATION';
      const check = this._checkAdminAccess(op, storeName, cleanItem.order_number || cleanItem.orderNumber || cleanItem.invoice_number || cleanItem.invoiceNumber || cleanItem.id);
      if (op === 'ENCAISSEMENT' && check && check.role !== 'admin' && check.role !== 'super_admin') {
        const existing = this.memoryStore[storeName][idx];
        const prevAdvance = Math.max(0, Number(existing.advance_paid) || 0);
        const newAdvance = Number(cleanItem.advance_paid);
        const total = Math.max(0, Number(existing.total_amount) || 0);
        if (
          cleanItem.total_amount !== existing.total_amount ||
          cleanItem.order_id !== existing.order_id ||
          cleanItem.client_id !== existing.client_id ||
          cleanItem.invoice_number !== existing.invoice_number ||
          !Number.isFinite(newAdvance) ||
          newAdvance < prevAdvance ||
          newAdvance > total ||
          cleanItem.balance_due !== Math.max(0, total - newAdvance)
        ) {
          this.logAudit({
            username: check.username || 'inconnu',
            role: check.role || 'user',
            operation: 'ENCAISSEMENT_INVALIDE',
            targetType: 'invoices',
            targetNumber: existing.invoice_number || existing.id,
            result: 'REFUSÉ',
            details: 'Tentative de modification non autorisée des montants lors d\'un encaissement'
          });
          throw new Error('Modification non autorisée des champs de la facture lors de l\'encaissement.');
        }
      }
    }

    if (storeName === 'cash_movements') {
      const allowedTypes = new Set(['ENCAISSEMENT', 'DEPENSE', 'VIREMENT_BANQUE']);
      if (!allowedTypes.has(cleanItem.type)) {
        throw new Error('Type de mouvement de caisse invalide.');
      }
      const amt = Number(cleanItem.amount);
      if (!Number.isFinite(amt) || amt <= 0) {
        throw new Error('Le montant du mouvement de caisse doit être supérieur à 0.');
      }
      cleanItem.amount = Math.round(amt);
      cleanItem.direction = cleanItem.type === 'ENCAISSEMENT' ? 'IN' : 'OUT';
      if (idx >= 0) {
        this._checkAdminAccess('MODIFICATION', 'cash_movements', cleanItem.reference || cleanItem.id);
      } else if (cleanItem.type === 'VIREMENT_BANQUE') {
        this._checkAdminAccess('VIREMENT_BANQUE', 'cash_movements', cleanItem.reference || cleanItem.id);
      }
    }

    if (idx >= 0) {
      this.memoryStore[storeName][idx] = cleanItem;
    } else {
      this.memoryStore[storeName].push(cleanItem);
    }

    this.persistStore(storeName);

    // Écriture asynchrone non-bloquante vers IndexedDB
    if (this.useIndexedDB && this.idb) {
      try {
        const tx = this.idb.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).put(cleanItem);
      } catch (e) {}
    }

    return cleanItem;
  }

  async delete(storeName, id) {
    this._assertValidStore(storeName);
    if (storeName === 'audit_logs') {
      throw new Error('Les journaux d\'audit ne peuvent pas être supprimés.');
    }
    if (storeName === 'orders' || storeName === 'invoices' || storeName === 'cash_movements') {
      const existing = (this.memoryStore[storeName] || []).find(x => x.id === id);
      const targetNum = existing ? (existing.order_number || existing.orderNumber || existing.invoice_number || existing.invoiceNumber || existing.reference || id) : id;
      this._checkAdminAccess('SUPPRESSION', storeName, targetNum);
    }
    if (this.memoryStore[storeName]) {
      this.memoryStore[storeName] = this.memoryStore[storeName].filter(x => x.id !== id);
      this.persistStore(storeName);
    }

    if (this.useIndexedDB && this.idb) {
      try {
        const tx = this.idb.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).delete(id);
      } catch (e) {}
    }

    return true;
  }

  async clearStore(storeName) {
    this._assertValidStore(storeName);
    if (storeName === 'audit_logs') {
      throw new Error('Les journaux d\'audit ne peuvent pas être effacés.');
    }
    this._checkAdminAccess('SUPPRESSION_MASSE', storeName, 'TOUS');
    this.memoryStore[storeName] = [];
    this.persistStore(storeName);

    if (this.useIndexedDB && this.idb) {
      try {
        const tx = this.idb.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).clear();
      } catch (e) {}
    }

    return true;
  }

  // Gestion des Paramètres (Settings)
  async getSetting(key, defaultValue = null) {
    if (DANGEROUS_KEYS.has(key)) return defaultValue;
    if (this.memoryStore.settings[key] !== undefined) {
      return this.memoryStore.settings[key];
    }
    return defaultValue;
  }

  async saveSetting(key, value) {
    if (DANGEROUS_KEYS.has(key)) {
      throw new Error('Clé de paramètre invalide.');
    }
    const workshopKeys = new Set([
      'workshop_name',
      'workshop_slogan',
      'workshop_phone',
      'workshop_address',
      'workshop_currency',
      'workshop_terms',
      'workshop_logo'
    ]);
    const op = workshopKeys.has(key) ? 'MODIFICATION_PARAMETRES_ATELIER' : 'MODIFICATION_PARAMETRES';
    this._checkAdminAccess(op, 'settings', key);
    const cleanVal = this._sanitizeValue(value);
    this.memoryStore.settings[key] = cleanVal;
    this.persistStore('settings');

    if (this.useIndexedDB && this.idb) {
      try {
        const tx = this.idb.transaction('settings', 'readwrite');
        tx.objectStore('settings').put({ key, value: cleanVal, updated_at: new Date().toISOString() });
      } catch (e) {}
    }
    return cleanVal;
  }

  async getAllSettings() {
    return { ...this.memoryStore.settings };
  }

  // Export complet en JSON
  async exportData() {
    this._checkAdminAccess('EXPORT_SAUVEGARDE', 'system', 'backup');
    return {
      version: 2,
      exported_at: new Date().toISOString(),
      workshop_info: await this.getAllSettings(),
      clients: await this.getAll('clients'),
      measurements: await this.getAll('measurements'),
      orders: await this.getAll('orders'),
      invoices: await this.getAll('invoices'),
      tailors: await this.getAll('tailors'),
      expenses: await this.getAll('expenses'),
      cash_movements: await this.getAll('cash_movements')
    };
  }

  // Importation et restauration sécurisée
  async importData(data) {
    this._checkAdminAccess('IMPORT_SAUVEGARDE', 'system', 'backup');
    if (!data || typeof data !== 'object' || Array.isArray(data) || !Array.isArray(data.clients)) {
      throw new Error('Format de fichier de sauvegarde invalide.');
    }

    const sanitizeArray = (arr, name) => {
      if (arr === undefined || arr === null) return [];
      if (!Array.isArray(arr)) {
        throw new Error(`Format invalide pour ${name}.`);
      }
      return arr
        .filter(item => item && typeof item === 'object' && !Array.isArray(item))
        .map(item => this._sanitizeValue(item));
    };

    const rawInfo = (data.workshop_info && typeof data.workshop_info === 'object' && !Array.isArray(data.workshop_info))
      ? this._sanitizeValue(data.workshop_info)
      : {};

    // Valider le logo si présent
    if (rawInfo.workshop_logo && typeof rawInfo.workshop_logo === 'string') {
      const logo = rawInfo.workshop_logo.trim();
      const isSafeAsset = /^\.\/assets\/[a-zA-Z0-9_./-]+$/.test(logo) && !logo.includes('..');
      const isSafeDataImg = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(logo);
      if (!isSafeAsset && !isSafeDataImg) {
        rawInfo.workshop_logo = null;
      }
    }

    this.memoryStore.clients = sanitizeArray(data.clients, 'clients');
    this.memoryStore.measurements = sanitizeArray(data.measurements, 'measurements');
    this.memoryStore.orders = sanitizeArray(data.orders, 'orders');
    this.memoryStore.invoices = sanitizeArray(data.invoices, 'invoices');
    this.memoryStore.tailors = sanitizeArray(data.tailors, 'tailors');
    this.memoryStore.expenses = sanitizeArray(data.expenses, 'expenses');
    this.memoryStore.cash_movements = sanitizeArray(data.cash_movements, 'cash_movements');
    this.memoryStore.settings = rawInfo;

    const stores = ['clients', 'measurements', 'orders', 'invoices', 'tailors', 'expenses', 'cash_movements', 'settings'];
    stores.forEach(s => this.persistStore(s));

    if (this.useIndexedDB && this.idb) {
      await this.syncMemoryToIDB();
    }
    return true;
  }

  // Paramètres minimaux indispensables au fonctionnement (aucune donnée fictive chargée)
  ensureEssentialSettings() {
    if (!this.memoryStore.settings || typeof this.memoryStore.settings !== 'object' || Array.isArray(this.memoryStore.settings)) {
      this.memoryStore.settings = {};
    }
    if (!this.memoryStore.settings.workshop_currency) {
      this.memoryStore.settings = {
        ...this.memoryStore.settings,
        workshop_currency: 'FCFA'
      };
      this.persistStore('settings');
    }
  }

  async seedDemoData() {
    this._checkAdminAccess('REINITIALISATION_DEMO', 'system', 'demo');
    throw new Error('Le chargement des données de démonstration est désactivé dans cette version.');
  }
}

// Instance globale singleton immédiate
window.atelierDB = new HybridDatabase();
