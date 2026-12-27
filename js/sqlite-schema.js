/**
 * Atelier Pro - Schéma SQLite Évolutif & Multi-Ateliers
 * Conçu pour gérer 1 000 000+ de factures avec index composites,
 * traçabilité des factures (audit log), file de synchronisation hors-ligne
 * et isolation stricte par atelier (workshop_id).
 */

const SQLITE_SCHEMA_SQL = `
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS workshops (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  code TEXT UNIQUE,
  phone TEXT,
  address TEXT,
  settings_json TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  username TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  permissions_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  UNIQUE(workshop_id, username)
);

CREATE TABLE IF NOT EXISTS clients (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  full_name TEXT NOT NULL,
  phone TEXT,
  address TEXT,
  notes TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_clients_workshop_name ON clients(workshop_id, full_name);
CREATE INDEX IF NOT EXISTS idx_clients_workshop_phone ON clients(workshop_id, phone);

CREATE TABLE IF NOT EXISTS measurements (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  data_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_measurements_client ON measurements(workshop_id, client_id);

CREATE TABLE IF NOT EXISTS tailors (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  full_name TEXT NOT NULL,
  phone TEXT,
  specialty TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tailors_workshop ON tailors(workshop_id);

CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  order_number TEXT NOT NULL,
  client_id TEXT NOT NULL,
  tailor_id TEXT,
  garment_type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'en_attente',
  deposit_date TEXT,
  fitting_date TEXT,
  delivery_date TEXT,
  total_amount INTEGER NOT NULL DEFAULT 0,
  notes TEXT,
  photo_path TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT,
  UNIQUE(workshop_id, order_number)
);
CREATE INDEX IF NOT EXISTS idx_orders_workshop_date ON orders(workshop_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_orders_workshop_client ON orders(workshop_id, client_id);
CREATE INDEX IF NOT EXISTS idx_orders_workshop_status ON orders(workshop_id, status);

CREATE TABLE IF NOT EXISTS invoices (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  invoice_number TEXT NOT NULL,
  order_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  total_amount INTEGER NOT NULL DEFAULT 0,
  advance_paid INTEGER NOT NULL DEFAULT 0,
  balance_due INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'impayee',
  is_archived INTEGER NOT NULL DEFAULT 0,
  issued_at TEXT NOT NULL,
  updated_at TEXT,
  UNIQUE(workshop_id, invoice_number)
);
CREATE INDEX IF NOT EXISTS idx_invoices_workshop_date ON invoices(workshop_id, issued_at DESC);
CREATE INDEX IF NOT EXISTS idx_invoices_workshop_client ON invoices(workshop_id, client_id);
CREATE INDEX IF NOT EXISTS idx_invoices_workshop_status ON invoices(workshop_id, status, is_archived);
CREATE INDEX IF NOT EXISTS idx_invoices_workshop_num ON invoices(workshop_id, invoice_number);

CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  invoice_id TEXT NOT NULL,
  amount INTEGER NOT NULL,
  paid_at TEXT NOT NULL,
  note TEXT
);
CREATE INDEX IF NOT EXISTS idx_payments_invoice ON payments(workshop_id, invoice_id);

CREATE TABLE IF NOT EXISTS expenses (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  category TEXT,
  description TEXT NOT NULL,
  amount INTEGER NOT NULL,
  expense_date TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_expenses_workshop_date ON expenses(workshop_id, expense_date DESC);

CREATE TABLE IF NOT EXISTS invoice_audit_log (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  invoice_id TEXT NOT NULL,
  action TEXT NOT NULL,
  actor_username TEXT NOT NULL,
  reason TEXT,
  before_json TEXT,
  after_json TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_invoice ON invoice_audit_log(workshop_id, invoice_id);

CREATE TABLE IF NOT EXISTS sync_queue (
  id TEXT PRIMARY KEY,
  workshop_id TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  operation TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sync_pending ON sync_queue(workshop_id, status, created_at);
`;

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { SQLITE_SCHEMA_SQL };
} else {
  window.SQLITE_SCHEMA_SQL = SQLITE_SCHEMA_SQL;
}
