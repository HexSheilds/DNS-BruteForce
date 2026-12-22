'use strict';

const API_BASE = 'https://api.mnemonic.no/pdns/v3';

function createMnemonicProvider() {
  return {
    name: 'Mnemonic',

    async search(domain, options = {}) {
      if (typeof domain !== 'string' || !domain.trim()) {
        throw new Error('A valid domain is required');
      }

      const limit = options.limit ?? 1000;
      const initialOffset = options.offset ?? 0;
      const maxPages = options.maxPages ?? 100;

      if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
        throw new Error('Limit must be between 1 and 1000');
      }

      if (!Number.isInteger(initialOffset) || initialOffset < 0) {
        throw new Error('Offset must be a non-negative integer');
      }

      if (!Number.isInteger(maxPages) || maxPages < 1) {
        throw new Error('maxPages must be a positive integer');
      }

      const records = [];
      const pages = [];

      let offset = initialOffset;
      let totalAvailable = null;

      for (let page = 0; page < maxPages; page++) {
        const url = new URL(
          `${API_BASE}/${encodeURIComponent(domain.trim())}`
        );

        url.searchParams.set('limit', String(limit));
        url.searchParams.set('offset', String(offset));

        const response = await fetch(url, {
          signal: AbortSignal.timeout(15000)
        });

        if (!response.ok) {
          throw new Error(
            `Mnemonic API HTTP error: ${response.status}`
          );
        }

        const payload = await response.json();

        if (
          payload.responseCode !== 200 ||
          !Array.isArray(payload.data) ||
          !Number.isInteger(payload.count) ||
          !Number.isInteger(payload.size)
        ) {
          throw new Error('Invalid Mnemonic API response');
        }

        if (
          totalAvailable !== null &&
          totalAvailable !== payload.count
        ) {
          throw new Error('Mnemonic result count changed during pagination');
        }

        totalAvailable = payload.count;

        pages.push({
          offset,
          size: payload.size
        });

        if (payload.size !== payload.data.length) {
          throw new Error('Mnemonic response size mismatch');
        }

        const pageRecords = payload.data.map((item) => ({
          hostname: item.query,
          type: item.rrtype,
          value: item.answer,

          observedAt: item.lastSeenTimestamp,
          firstSeen: item.firstSeenTimestamp,
          lastSeen: item.lastSeenTimestamp,

          raw: item,
          query: item.query
        }));

        records.push(...pageRecords);

        if (records.length >= totalAvailable) {
          break;
        }

        if (pageRecords.length === 0) {
          throw new Error('Mnemonic returned an empty page before completion');
        }

        offset += pageRecords.length;
      }

      const truncated = records.length < totalAvailable;

      return {
        records,

        metadata: {
          queriedAt: new Date().toISOString(),
          responseCode: 200,
          count: totalAvailable,
          limit,
          offset: initialOffset,
          size: records.length,
          pagesFetched: pages.length,
          pages,
          truncated,
          messages: [],
          providerMetadata: {}
        }
      };
    }
  };
}

module.exports = {
  createMnemonicProvider
};
