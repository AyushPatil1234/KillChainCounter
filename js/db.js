/**
 * Kill Chain Counter - In-Browser IndexedDB Layer (db.js)
 * Persists match history, per-MITRE mitigation mastery stats, and custom JSON/CSV question packs offline.
 */

window.KCC_DB = (() => {
  const DB_NAME = 'KillChainCounterDB';
  const DB_VERSION = 1;
  let dbPromise = null;

  function openDb() {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise((resolve) => {
      if (!window.indexedDB) {
        resolve(null);
        return;
      }
      try {
        const req = window.indexedDB.open(DB_NAME, DB_VERSION);
        req.onupgradeneeded = (event) => {
          const db = event.target.result;
          if (!db.objectStoreNames.contains('matchHistory')) {
            db.createObjectStore('matchHistory', { keyPath: 'id', autoIncrement: true });
          }
          if (!db.objectStoreNames.contains('mitigationStats')) {
            db.createObjectStore('mitigationStats', { keyPath: 'mitreId' });
          }
          if (!db.objectStoreNames.contains('customPacks')) {
            db.createObjectStore('customPacks', { keyPath: 'key' });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch (_err) {
        resolve(null);
      }
    });
    return dbPromise;
  }

  async function withStore(storeName, mode, fn) {
    const db = await openDb();
    if (!db) return null;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(storeName, mode);
        const store = tx.objectStore(storeName);
        const req = fn(store);
        if (req && typeof req.onsuccess !== 'undefined') {
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => resolve(null);
        } else {
          tx.oncomplete = () => resolve(true);
          tx.onerror = () => resolve(null);
        }
      } catch (_err) {
        resolve(null);
      }
    });
  }

  async function saveMatchRecord(record) {
    return withStore('matchHistory', 'readwrite', (store) => store.add(record));
  }

  async function getMatchHistory(limit = 25) {
    const all = await withStore('matchHistory', 'readonly', (store) => store.getAll());
    if (!Array.isArray(all)) return [];
    return all.sort((a, b) => (b.id || 0) - (a.id || 0)).slice(0, limit);
  }

  async function clearMatchHistory() {
    return withStore('matchHistory', 'readwrite', (store) => store.clear());
  }

  async function recordMitigationOutcome(mitreId, outcomeType) {
    const db = await openDb();
    if (!db) return null;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction('mitigationStats', 'readwrite');
        const store = tx.objectStore('mitigationStats');
        const getReq = store.get(mitreId);
        getReq.onsuccess = () => {
          const existing = getReq.result || {
            mitreId,
            optimal: 0,
            partial: 0,
            mismatch: 0,
            lastUsedAt: null
          };
          if (outcomeType === 'optimal') existing.optimal += 1;
          else if (outcomeType === 'partial') existing.partial += 1;
          else if (outcomeType === 'mismatch') existing.mismatch += 1;
          existing.lastUsedAt = new Date().toISOString();
          store.put(existing);
        };
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(null);
      } catch (_err) {
        resolve(null);
      }
    });
  }

  async function getMitigationStats() {
    const all = await withStore('mitigationStats', 'readonly', (store) => store.getAll());
    return Array.isArray(all) ? all : [];
  }

  async function clearMitigationStats() {
    return withStore('mitigationStats', 'readwrite', (store) => store.clear());
  }

  async function saveCustomPack(packObj) {
    return withStore('customPacks', 'readwrite', (store) =>
      store.put({ key: 'activePack', ...packObj })
    );
  }

  async function getCustomPack() {
    return withStore('customPacks', 'readonly', (store) => store.get('activePack'));
  }

  async function clearCustomPack() {
    return withStore('customPacks', 'readwrite', (store) => store.delete('activePack'));
  }

  return {
    saveMatchRecord,
    getMatchHistory,
    clearMatchHistory,
    recordMitigationOutcome,
    getMitigationStats,
    clearMitigationStats,
    saveCustomPack,
    getCustomPack,
    clearCustomPack
  };
})();
