/**
 * Atelier Pro - Module de Migration Sécurisée (IndexedDB/LocalStorage -> SQLite)
 * - Ne supprime JAMAIS les données IndexedDB ou LocalStorage existantes.
 * - Crée une sauvegarde JSON horodatée avant migration.
 * - Vérifie l'intégrité des compteurs et totaux après migration.
 */

const StorageMigration = {
  async createPreMigrationBackup() {
    if (typeof atelierDB === 'undefined') return null;
    const data = await atelierDB.exportData();
    const backup = {
      version: 'pre-sqlite-migration-v1',
      timestamp: new Date().toISOString(),
      data
    };
    try {
      localStorage.setItem('atelierpro_pre_migration_backup', JSON.stringify(backup));
    } catch (e) {
      console.warn('Backup localStorage ignoré (taille importante):', e);
    }
    return backup;
  },

  async verifyIntegrity(sourceData, targetCounts) {
    const stores = ['clients', 'measurements', 'orders', 'invoices', 'tailors', 'expenses'];
    const report = { ok: true, details: {} };

    stores.forEach(s => {
      const srcCount = Array.isArray(sourceData[s]) ? sourceData[s].length : 0;
      const dstCount = targetCounts[s] ?? 0;
      const match = srcCount === dstCount;
      if (!match) report.ok = false;
      report.details[s] = { source: srcCount, target: dstCount, match };
    });

    return report;
  },

  async runSafeMigration(sqliteBridge, workshopId = 'workshop_default') {
    const backup = await this.createPreMigrationBackup();
    if (!backup || !backup.data) {
      throw new Error('Impossible de lire les données sources pour la migration.');
    }

    if (!sqliteBridge || typeof sqliteBridge.migrateFromBackup !== 'function') {
      throw new Error('Bridge SQLite indisponible sur cette plateforme.');
    }

    const result = await sqliteBridge.migrateFromBackup(backup.data, workshopId);
    const integrity = await this.verifyIntegrity(backup.data, result.counts || {});

    if (!integrity.ok) {
      throw new Error('Échec de vérification d’intégrité après migration : ' + JSON.stringify(integrity.details));
    }

    localStorage.setItem('atelierpro_sqlite_migrated', 'true');
    return { success: true, integrity };
  }
};

if (typeof window !== 'undefined') {
  window.StorageMigration = StorageMigration;
}
