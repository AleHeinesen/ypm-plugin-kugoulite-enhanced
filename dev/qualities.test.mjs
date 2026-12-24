import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Prevent index.js top-level auto-checkin timers from keeping Node alive.
for (const name of ['setTimeout', 'setInterval']) {
  const orig = globalThis[name];
  globalThis[name] = (...args) => {
    const t = orig(...args);
    if (t && typeof t.unref === 'function') t.unref();
    return t;
  };
}

function setupHost(storageInit = {}, settings = {}) {
  const store = new Map(Object.entries(storageInit));
  globalThis.host = {
    setting: (k) => settings[k] ?? '',
    language: () => 'zh-CN',
    storage: {
      get: (k) => (store.has(k) ? store.get(k) : null),
      set: (k, v) => store.set(k, String(v)),
      delete: (k) => store.delete(k),
    },
    crypto: {
      md5: () => '0123456789abcdef0123456789abcdef',
    },
    log: () => {},
  };
}

test('plugin.json declares 17 valid grouped qualities without redundant settings.quality', () => {
  const m = JSON.parse(fs.readFileSync(path.join(ROOT, 'plugin.json'), 'utf8'));
  assert.equal(m.qualities.length, 17);
  assert.equal(m.qualities.filter((q) => q.default).map((q) => q.id).join(','), 'high');
  assert.equal((m.settings || []).some((s) => s.key === 'quality'), false);
  const groups = new Set(m.qualities.map((q) => q.group));
  assert.deepEqual([...groups], ['音质', '魔法音乐']);
});

test('qualities() maps relate_goods privilege items and falls back on error', async () => {
  setupHost();
  const realFetch = globalThis.fetch;
  try {
    // Case 1: privilege response with 128, 320, flac, and VIP-gated hires
    globalThis.fetch = async (url) => {
      if (String(url).includes('/v1/get_res_privilege')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{
              relate_goods: [
                { quality: '128', privilege: 0, info: { bitrate: 128, filesize: 3200000, extname: 'mp3' } },
                { quality: '320', privilege: 0, info: { bitrate: 320, filesize: 8100000, extname: 'mp3' } },
                { quality: 'flac', privilege: 0, info: { bitrate: 960, filesize: 31000000, extname: 'flac' } },
                { quality: 'high', privilege: 10, info: { bitrate: 1920, filesize: 64000000, extname: 'flac' } },
              ],
            }],
          }),
        };
      }
      throw new Error('unexpected url: ' + url);
    };

    const mod = await import('../index.js');
    const list = await mod.qualities({ id: 'deadbeef000000000000000000000001:123:456:200' });
    const byId = Object.fromEntries(list.map((x) => [x.id, x]));
    assert.equal(byId.standard.bitRate, 128000);
    assert.equal(byId.standard.available, true);
    assert.equal(byId.high.bitRate, 320000);
    assert.equal(byId.lossless.size, 31000000);
    assert.equal(byId.lossless.format, 'flac');
    assert.equal(byId.hires.available, false);
    assert.equal(byId.hires.reason, 'VIP');
    assert.equal(byId.dolby.available, false);
    assert.equal(byId.piano.available, true);

    // Case 2: network failure falls back to full static list
    globalThis.fetch = async () => { throw new Error('offline'); };
    const fb = await mod.qualities({ id: 'deadbeef000000000000000000000001:123:456:200' });
    assert.equal(fb.length, 17);
    assert.equal(fb.every((x) => x.available === true), true);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('stream() honors passed quality directly and reports exact delivered tier ID', async () => {
  setupHost({}, { quality: 'standard' }); // stale setting must NOT override passed quality
  const realFetch = globalThis.fetch;
  try {
    let requestedQualityParam = '';
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes('/v5/url')) {
        requestedQualityParam = new URL(u).searchParams.get('quality');
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            url: ['http://fs.youthandroid.kugou.com/test.flac'],
            extName: 'flac',
            bitRate: 1920000,
            fileSize: 52000000,
          }),
        };
      }
      if (u.includes('fs.youthandroid.kugou.com') && opts?.headers?.Range) {
        return { status: 206 };
      }
      throw new Error('unexpected fetch: ' + u);
    };
    const mod = await import('../index.js');
    const st = await mod.stream({ id: 'deadbeef000000000000000000000001:123:456:200', quality: 'hires' });
    assert.equal(requestedQualityParam, 'high'); // Kugou API code for Hi-Res is 'high'
    assert.equal(st.quality, 'hires'); // normalized back to declared ID 'hires'
    assert.equal(st.type, 'flac');
    assert.equal(st.bitRate, 1920000);
  } finally {
    globalThis.fetch = realFetch;
  }
});
