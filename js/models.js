/**
 * AtelierPro - Modèles, Logique Métier & Utilitaires
 */

const AppModels = {
  // Échappement HTML strict contre les failles XSS
  escapeHtml(val) {
    if (val === null || val === undefined) return '';
    return String(val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;')
      .replace(/`/g, '&#96;');
  },

  // Nettoyage d'un numéro pour lien tel:
  sanitizeTelHref(phone) {
    if (!phone) return '';
    return String(phone).replace(/[^\d+]/g, '');
  },

  // Validation stricte d'une source d'image (bloque javascript:, data:image/svg+xml, etc.)
  sanitizeImageSrc(src, fallback = './assets/logo-manfera.png') {
    if (!src || typeof src !== 'string') return fallback;
    const trimmed = src.trim();
    if (/^\.\/assets\/[a-zA-Z0-9_./-]+$/.test(trimmed) && !trimmed.includes('..')) {
      return trimmed;
    }
    if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(trimmed)) {
      return trimmed;
    }
    return fallback;
  },

  // Protection contre l'injection de formules CSV (Excel / LibreOffice)
  sanitizeCSVCell(val) {
    if (val === null || val === undefined) return '';
    if (typeof val === 'number' && Number.isFinite(val)) return String(val);
    const str = String(val);
    if (/^[=+\-@\t\r]/.test(str)) {
      return "'" + str;
    }
    return str;
  },

  // Formatage strict FCFA : 25000 -> "25 000 FCFA"
  formatFCFA(amount) {
    if (amount === null || amount === undefined || isNaN(amount)) return '0 FCFA';
    const rounded = Math.round(Number(amount));
    const formatted = rounded.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
    return `${formatted} FCFA`;
  },

  // Nettoyage de saisie numérique
  parseInteger(val) {
    if (!val) return 0;
    const clean = val.toString().replace(/\s+/g, '').replace(/[^\d-]/g, '');
    const num = parseInt(clean, 10);
    return isNaN(num) ? 0 : num;
  },

  // Génération d'identifiant unique UUID
  generateId(prefix = 'id') {
    return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).substr(2, 6)}`;
  },

  // Statuts de commande
  ORDER_STATUSES: {
    EN_ATTENTE: {
      key: 'EN_ATTENTE',
      label: 'En attente',
      color: 'bg-amber-100 text-amber-800 border-amber-300',
      dotColor: '#D97706',
      icon: 'clock'
    },
    EN_COURS: {
      key: 'EN_COURS',
      label: 'Coupe & Montage',
      color: 'bg-blue-100 text-blue-800 border-blue-300',
      dotColor: '#2563EB',
      icon: 'scissors'
    },
    ESSAYAGE: {
      key: 'ESSAYAGE',
      label: 'Essayage',
      color: 'bg-purple-100 text-purple-800 border-purple-300',
      dotColor: '#7C3AED',
      icon: 'user-check'
    },
    PRET: {
      key: 'PRET',
      label: 'Prêt pour retrait',
      color: 'bg-emerald-100 text-emerald-800 border-emerald-300',
      dotColor: '#059669',
      icon: 'check-circle'
    },
    LIVRE: {
      key: 'LIVRE',
      label: 'Livré & Clôturé',
      color: 'bg-slate-100 text-slate-700 border-slate-300',
      dotColor: '#64748B',
      icon: 'package-check'
    }
  },

  // Statuts de paiement
  PAYMENT_STATUSES: {
    NON_PAYE: {
      key: 'NON_PAYE',
      label: 'Non payé',
      color: 'bg-rose-100 text-rose-800 border-rose-300',
      badgeClass: 'badge-danger'
    },
    ACOMPTE: {
      key: 'ACOMPTE',
      label: 'Acompte versé',
      color: 'bg-amber-100 text-amber-800 border-amber-300',
      badgeClass: 'badge-warning'
    },
    SOLDE: {
      key: 'SOLDE',
      label: 'Soldé',
      color: 'bg-emerald-100 text-emerald-800 border-emerald-300',
      badgeClass: 'badge-success'
    }
  },

  // Genres clients
  GENDERS: {
    HOMME: { key: 'HOMME', label: 'Homme', icon: 'user' },
    FEMME: { key: 'FEMME', label: 'Femme', icon: 'user' },
    ENFANT: { key: 'ENFANT', label: 'Enfant', icon: 'smile' }
  },

  // Calcul automatique du solde et statut de paiement
  computeInvoiceFinancials(totalAmount, advancePaid) {
    const total = Math.max(0, this.parseInteger(totalAmount));
    const advance = Math.max(0, this.parseInteger(advancePaid));
    const balance = Math.max(0, total - advance);

    let status = 'NON_PAYE';
    if (advance >= total && total > 0) {
      status = 'SOLDE';
    } else if (advance > 0) {
      status = 'ACOMPTE';
    }

    return {
      total_amount: total,
      advance_paid: advance,
      balance_due: balance,
      payment_status: status
    };
  },

  // Formats de date
  formatDate(dateStr, includeTime = false) {
    if (!dateStr) return '-';
    try {
      const d = new Date(dateStr);
      if (isNaN(d.getTime())) return dateStr;
      const opts = { day: '2-digit', month: 'short', year: 'numeric' };
      if (includeTime) {
        opts.hour = '2-digit';
        opts.minute = '2-digit';
      }
      return d.toLocaleDateString('fr-FR', opts);
    } catch {
      return dateStr;
    }
  },

  // Alerte délai livraison
  getDeliveryAlert(deliveryDateStr, isDelivered = false) {
    if (isDelivered || !deliveryDateStr) return null;
    const target = new Date(deliveryDateStr);
    const now = new Date();
    // Normaliser à minuit
    target.setHours(0,0,0,0);
    now.setHours(0,0,0,0);

    const diffDays = Math.round((target - now) / 86400000);

    if (diffDays < 0) {
      return {
        type: 'danger',
        label: `En retard de ${Math.abs(diffDays)} j`,
        urgency: 3
      };
    } else if (diffDays === 0) {
      return {
        type: 'urgent',
        label: "À livrer AUJOURD'HUI !",
        urgency: 2
      };
    } else if (diffDays <= 3) {
      return {
        type: 'warning',
        label: `Dans ${diffDays} jour${diffDays > 1 ? 's' : ''}`,
        urgency: 1
      };
    } else if (diffDays <= 7) {
      return {
        type: 'info',
        label: `Dans ${diffDays} jours (cette semaine)`,
        urgency: 0
      };
    }
    return null;
  },

  // Nettoyage et formatage du numéro pour WhatsApp
  formatPhoneForWhatsApp(phone) {
    if (!phone) return '';
    let cleaned = phone.replace(/[^\d+]/g, '');
    if (cleaned.startsWith('00')) {
      cleaned = '+' + cleaned.substring(2);
    }
    // Si pas d'indicatif pays (+), proposer sans le zéro initial ou garder tel quel
    if (!cleaned.startsWith('+')) {
      // Par défaut on laisse l'utilisateur ou on ajoute si connu
      cleaned = cleaned.replace(/^0+/, '');
    } else {
      cleaned = cleaned.replace('+', '');
    }
    return cleaned;
  },

  // Génération du message WhatsApp pour une commande / facture
  buildWhatsAppMessage({ clientName, orderNumber, garmentType, totalAmount, advancePaid, balanceDue, deliveryDate, workshopName, workshopPhone }) {
    const isSolde = balanceDue <= 0;
    const dateFormatted = this.formatDate(deliveryDate);

    let msg = `Bonjour *${clientName}*,\n\n`;
    msg += `Voici le point de votre commande chez *${workshopName}* :\n`;
    msg += `🏷️ *N° Commande :* ${orderNumber}\n`;
    msg += `👗 *Tenue :* ${garmentType}\n`;
    msg += `💰 *Montant total :* ${this.formatFCFA(totalAmount)}\n`;
    msg += `💵 *Avance versée :* ${this.formatFCFA(advancePaid)}\n`;
    if (isSolde) {
      msg += `✅ *Reste à payer :* 0 FCFA (Commande soldée)\n`;
    } else {
      msg += `⏳ *Reste à payer :* ${this.formatFCFA(balanceDue)}\n`;
    }
    msg += `📅 *Date de livraison prévue :* ${dateFormatted}\n\n`;
    msg += `Merci pour votre confiance !\n`;
    msg += `📞 Contact atelier : ${workshopPhone}`;

    return msg;
  },

  // Lien WhatsApp direct
  generateWhatsAppLink(phone, message) {
    const cleanPhone = this.formatPhoneForWhatsApp(phone);
    const encoded = encodeURIComponent(message);
    if (cleanPhone) {
      return `https://wa.me/${cleanPhone}?text=${encoded}`;
    }
    return `https://api.whatsapp.com/send?text=${encoded}`;
  },

  // Export CSV avec BOM UTF-8 pour ouverture parfaite dans Excel (protégé contre CSV Injection)
  downloadCSV(headers, rows, filename = 'export.csv') {
    const escapeCol = (val) => {
      if (val === null || val === undefined) return '""';
      const safe = this.sanitizeCSVCell(val);
      const str = safe.toString().replace(/"/g, '""');
      return `"${str}"`;
    };

    const headerLine = headers.map(escapeCol).join(';');
    const dataLines = rows.map(r => r.map(escapeCol).join(';')).join('\r\n');
    const csvContent = '\uFEFF' + headerLine + '\r\n' + dataLines;

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }
};

window.AppModels = AppModels;
