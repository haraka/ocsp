/**
 * A Map-backed least-recently-used cache.
 *
 * @template K, V
 */
export class LRUCache {
  #max
  /** @type {Map<K, V>} */
  #cache = new Map()

  /** @param {number} maxSize Entries kept before the oldest is evicted. */
  constructor (maxSize) {
    this.#max = maxSize
  }

  /**
   * @param {K} key
   * @returns {V | undefined}
   */
  get (key) {
    if (!this.#cache.has(key)) return undefined
    const value = /** @type {V} */ (this.#cache.get(key))
    this.#cache.delete(key)
    this.#cache.set(key, value)
    return value
  }

  /**
   * @param {K} key
   * @param {V} value
   */
  set (key, value) {
    if (this.#cache.has(key)) this.#cache.delete(key)
    else if (this.#cache.size >= this.#max) this.#cache.delete(/** @type {K} */ (this.#cache.keys().next().value))
    this.#cache.set(key, value)
  }
}
