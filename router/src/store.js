// The default cache: least recently used entries go first, bounded by count and by size.
//
// A store is `{ get(key), set(key, value, ttlSeconds) }` with string values, sync or async, so
// a key-value service fits as it is. A store is not trusted (see collateral.js).

/**
 * @param {{ maxEntries?: number, maxBytes?: number }} [options]
 */
export function createMemoryStore({ maxEntries = 1024, maxBytes = 16 * 1024 * 1024 } = {}) {
  /** @type {Map<string, string>} */
  const entries = new Map();
  let bytes = 0;
  const sizeOf = (key, value) => 2 * (key.length + value.length);
  const drop = (key) => {
    const value = entries.get(key);
    if (value === undefined) return;
    bytes -= sizeOf(key, value);
    entries.delete(key);
  };
  return {
    get(key) {
      const value = entries.get(key);
      if (value === undefined) return undefined;
      // A Map keeps insertion order: putting the entry back makes it the newest.
      entries.delete(key);
      entries.set(key, value);
      return value;
    },
    // Every entry carries its own expiry, which the collateral source checks against its clock,
    // so the time to live is not needed here: an expired entry is replaced or pushed out.
    set(key, value, _ttlSeconds) {
      drop(key);
      if (sizeOf(key, value) > maxBytes) return;
      entries.set(key, value);
      bytes += sizeOf(key, value);
      while (entries.size > maxEntries || bytes > maxBytes) drop(entries.keys().next().value);
    },
    delete: drop,
    get size() {
      return entries.size;
    },
  };
}
