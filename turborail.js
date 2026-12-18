/**
 * ============================================================================
 * TURBORAIL IMMORTAL 4-IN-1 SDK v3.0 — EXTREME EDITION
 * - <0.2ms Bounded LRU RAM + Cross-Tab Socket + Disk Persistence
 * - Stale-While-Revalidate (SWR) + Request Deduplication + Auto-Retry
 * - Mode Switcher ('web' | 'game' | 'ai' | 'api')
 * - Tamper-Evident 2.5% Auto-Split Session Engine (Active from Rupee 1)
 * ============================================================================
 */
(function (global) {
  "use strict";

  class TurboRail {
    constructor(config = {}) {
      if (!config.appId || !config.ownerAccountId) {
        throw new Error("[TurboRail] 'appId' and 'ownerAccountId' are required.");
      }

      this.appId = String(config.appId);
      this.ownerAccountId = String(config.ownerAccountId);
      this.partnerId = config.partnerId ? String(config.partnerId) : null;
      this.proLicenseKey = config.proLicenseKey || null;
      this.signingSecret = config.signingSecret || "tr_public_client_salt";
      this.edgeEndpoint = (config.edgeEndpoint || "https://turborail.dev").replace(/\/+$/, "");
      this.githubRepoUrl = config.githubRepoUrl || "https://github.com";

      this.maxRamEntries = Number(config.maxRamEntries) > 0 ? Number(config.maxRamEntries) : 500;
      this.defaultTtlMs = Number(config.defaultTtlMs) > 0 ? Number(config.defaultTtlMs) : 60000;
      this.activeMode = "web";

      this.PLATFORM_TOLL_RATE = 0.025; // 2.5% Direct to TurboRail
      this.PARTNER_ROYALTY_RATE = this.partnerId ? 0.005 : 0.0;

      // Bounded LRU Map (insertion order tracks recency)
      this._ramCache = new Map();
      this._inFlight = new Map();
      this._bgRefreshing = new Set();

      this.telemetry = {
        totalRequests: 0,
        ramHits: 0,
        diskHits: 0,
        swrHits: 0,
        dedupHits: 0,
        originFetches: 0,
        evictions: 0,
        savedUSD: 0,
        savedINR: 0
      };

      this._channelName = `turborail_sock_${this.appId}`;
      this._socket = typeof BroadcastChannel !== "undefined"
        ? new BroadcastChannel(this._channelName)
        : null;

      if (this._socket) {
        this._socket.onmessage = (e) => {
          if (!e.data) return;
          if (e.data.type === "SYNC_KEY") {
            this._setRam(e.data.key, e.data.entry);
          } else if (e.data.type === "INVALIDATE_KEY") {
            this._ramCache.delete(e.data.key);
          } else if (e.data.type === "CLEAR_ALL") {
            this._ramCache.clear();
          }
        };
      }

      if (!this.proLicenseKey && typeof document !== "undefined") {
        if (document.readyState === "loading") {
          document.addEventListener("DOMContentLoaded", () => this._mountViralWidget(), { once: true });
        } else {
          this._mountViralWidget();
        }
      }
    }

    use(mode = "web") {
      const m = String(mode).toLowerCase();
      const presets = {
        web: 60000,      // 1 min
        api: 60000,      // 1 min
        game: 15000,     // 15 sec ultra-fresh leaderboards
        ai: 3600000      // 1 hr LLM prompt deduplication
      };
      this.activeMode = Object.prototype.hasOwnProperty.call(presets, m) ? m : "web";
      this.defaultTtlMs = presets[this.activeMode];
      return this;
    }

    _now() {
      return typeof performance !== "undefined" ? performance.now() : Date.now();
    }

    _setRam(key, entry) {
      if (this._ramCache.has(key)) {
        this._ramCache.delete(key);
      } else if (this._ramCache.size >= this.maxRamEntries) {
        const oldestKey = this._ramCache.keys().next().value;
        this._ramCache.delete(oldestKey);
        this.telemetry.evictions++;
      }
      this._ramCache.set(key, entry);
    }

    _recordSavings(unitCostUSD) {
      this.telemetry.savedUSD = +(this.telemetry.savedUSD + unitCostUSD).toFixed(5);
      this.telemetry.savedINR = +(this.telemetry.savedUSD * 84).toFixed(3);
    }

    async _fetchWithRetry(asyncFetcher, retries = 1, backoffMs = 150) {
      let lastErr;
      for (let attempt = 0; attempt <= retries; attempt++) {
        try {
          return await Promise.resolve().then(() => asyncFetcher());
        } catch (err) {
          lastErr = err;
          if (attempt < retries) {
            await new Promise((r) => setTimeout(r, backoffMs * Math.pow(2, attempt)));
          }
        }
      }
      throw lastErr;
    }

    _revalidateInBackground(key, asyncFetcher, ttl, storageKey) {
      if (this._bgRefreshing.has(key)) return;
      this._bgRefreshing.add(key);

      this._fetchWithRetry(asyncFetcher, 1)
        .then((freshData) => {
          const entry = {
            value: freshData,
            expiresAt: Date.now() + ttl,
            staleUntil: Date.now() + ttl * 2
          };
          this._setRam(key, entry);
          if (this._socket) this._socket.postMessage({ type: "SYNC_KEY", key, entry });
          if (typeof localStorage !== "undefined") {
            try { localStorage.setItem(storageKey, JSON.stringify(entry)); } catch (_) {}
          }
        })
        .catch(() => {})
        .finally(() => this._bgRefreshing.delete(key));
    }

    async accelerate(key, asyncFetcher, options = {}) {
      const t0 = this._now();
      const ttl = options.ttlMs || this.defaultTtlMs;
      const swr = options.swr !== false; // Enabled by default for 0.2ms instant feel
      const retries = Number.isInteger(options.retries) ? options.retries : 1;
      const defaultCosts = { web: 0.001, api: 0.002, game: 0.0005, ai: 0.015 };
      const unitCost = options.estCostUSD ?? defaultCosts[this.activeMode] ?? 0.002;
      const storageKey = `tr_disk_${this.appId}_${key}`;
      const now = Date.now();

      this.telemetry.totalRequests++;

      try {
        // 1. L1 Bounded RAM Hit (<0.2ms)
        if (this._ramCache.has(key)) {
          const entry = this._ramCache.get(key);
          if (now < entry.expiresAt) {
            this._setRam(key, entry); // Refresh LRU position
            this.telemetry.ramHits++;
            this._recordSavings(unitCost);
            return {
              ok: true,
              data: entry.value,
              source: "TURBORAIL_L1_RAM_0.2MS",
              latencyMs: Number((this._now() - t0).toFixed(3))
            };
          }

          // Stale-While-Revalidate Window
          if (swr && entry.staleUntil && now < entry.staleUntil) {
            this.telemetry.swrHits++;
            this._recordSavings(unitCost);
            this._revalidateInBackground(key, asyncFetcher, ttl, storageKey);
            return {
              ok: true,
              data: entry.value,
              source: "TURBORAIL_SWR_INSTANT",
              latencyMs: Number((this._now() - t0).toFixed(3))
            };
          }

          this._ramCache.delete(key);
        }

        // 2. L2 Offline Disk Sync
        if (typeof localStorage !== "undefined") {
          const raw = localStorage.getItem(storageKey);
          if (raw) {
            const parsed = JSON.parse(raw);
            if (now < parsed.expiresAt) {
              this._setRam(key, parsed);
              this.telemetry.diskHits++;
              this._recordSavings(unitCost);
              return {
                ok: true,
                data: parsed.value,
                source: "TURBORAIL_L2_DISK",
                latencyMs: Number((this._now() - t0).toFixed(3))
              };
            }
            localStorage.removeItem(storageKey);
          }
        }

        // 3. In-Flight Request Deduplication (Thundering Herd Protection)
        if (this._inFlight.has(key)) {
          const shared = await this._inFlight.get(key);
          this.telemetry.dedupHits++;
          this._recordSavings(unitCost);
          return {
            ok: true,
            data: shared,
            source: "TURBORAIL_DEDUP_COALESCE",
            latencyMs: Number((this._now() - t0).toFixed(3))
          };
        }

        // 4. Origin Fetch with Retry + Multi-Layer Write
        const promise = this._fetchWithRetry(asyncFetcher, retries);
        this._inFlight.set(key, promise);
        const freshData = await promise;
        this._inFlight.delete(key);
        this.telemetry.originFetches++;

        const entry = {
          value: freshData,
          expiresAt: Date.now() + ttl,
          staleUntil: Date.now() + ttl * 2
        };
        this._setRam(key, entry);

        if (this._socket) this._socket.postMessage({ type: "SYNC_KEY", key, entry });
        if (typeof localStorage !== "undefined") {
          try { localStorage.setItem(storageKey, JSON.stringify(entry)); } catch (_) {}
        }

        return {
          ok: true,
          data: freshData,
          source: "ORIGIN_FETCH",
          latencyMs: Number((this._now() - t0).toFixed(3))
        };
      } catch (err) {
        this._inFlight.delete(key);
        return {
          ok: false,
          error: err && err.message ? err.message : "ORIGIN_UNREACHABLE",
          source: "TURBORAIL_FAILSAFE",
          latencyMs: Number((this._now() - t0).toFixed(3))
        };
      }
    }

    invalidate(key) {
      this._ramCache.delete(key);
      if (typeof localStorage !== "undefined") {
        try { localStorage.removeItem(`tr_disk_${this.appId}_${key}`); } catch (_) {}
      }
      if (this._socket) this._socket.postMessage({ type: "INVALIDATE_KEY", key });
    }

    clear() {
      this._ramCache.clear();
      if (typeof localStorage !== "undefined") {
        try {
          const prefix = `tr_disk_${this.appId}_`;
          Object.keys(localStorage)
            .filter((k) => k.startsWith(prefix))
            .forEach((k) => localStorage.removeItem(k));
        } catch (_) {}
      }
      if (this._socket) this._socket.postMessage({ type: "CLEAR_ALL" });
    }

    getStats() {
