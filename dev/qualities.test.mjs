import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const realSetTimeout = globalThis.setTimeout;
const sleep = (ms) => new Promise((r) => realSetTimeout(r, ms));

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
      set: (k, v) => store.set(k, v),
      remove: (k) => store.delete(k),
    },
    crypto: {
      md5: (s) => crypto.createHash('md5').update(String(s)).digest('hex'),
    },
    log: () => {},
  };
}

test('plugin.json declares only the 4 original audio qualities up to Hi-Res', () => {
  const m = JSON.parse(fs.readFileSync(path.join(ROOT, 'plugin.json'), 'utf8'));
  assert.deepEqual(m.qualities.map((q) => q.id), ['standard', 'high', 'lossless', 'hires']);
  assert.equal(m.qualities.filter((q) => q.default).map((q) => q.id).join(','), 'hires');
  assert.equal((m.settings || []).some((s) => s.key === 'quality'), false);
});

test('qualities() maps original relate_goods tiers, ignores Viper/DSD/magic, and falls back on error', async () => {
  setupHost();
  const realFetch = globalThis.fetch;
  try {
    // Case 1: privilege response with original tiers plus processed tiers that must be excluded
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
                { quality: 'viper_tape', privilege: 0, info: { bitrate: 2400, filesize: 90000000, extname: 'flac' } },
                { quality: 'super', privilege: 0, info: { bitrate: 11289, filesize: 280000000, extname: 'dff' } },
                { quality: 'piano', privilege: 0, info: { bitrate: 320, filesize: 8000000, extname: 'mp3' } },
              ],
            }],
          }),
        };
      }
      throw new Error('unexpected url: ' + url);
    };

    const mod = await import('../index.js');
    const list = await mod.qualities({ id: 'deadbeef000000000000000000000001:123:456:200' });
    assert.deepEqual(list.map((x) => x.id), ['standard', 'high', 'lossless', 'hires']);
    const byId = Object.fromEntries(list.map((x) => [x.id, x]));
    assert.equal(byId.standard.bitRate, 128000);
    assert.equal(byId.standard.available, true);
    assert.equal(byId.high.bitRate, 320000);
    assert.equal(byId.lossless.size, 31000000);
    assert.equal(byId.lossless.format, 'flac');
    assert.equal(byId.hires.available, false);
    assert.equal(byId.hires.reason, 'VIP');
    assert.equal(byId.hires.size, 64000000);

    // Case 2: network failure falls back to the 4 original tiers
    globalThis.fetch = async () => { throw new Error('offline'); };
    const fb = await mod.qualities({ id: 'deadbeef000000000000000000000001:123:456:200' });
    assert.equal(fb.length, 4);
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

test('qualities() enables VIP tiers for VIP accounts (checkinCache.vip) and sends vip=1', async () => {
  // Load module fresh via query string so checkinCache initializes from storage.
  setupHost({
    token: 'tok',
    userid: '10001',
    checkin: { at: Date.now(), vip: true, signed: true },
  });
  const realFetch = globalThis.fetch;
  try {
    let sentVip = null;
    globalThis.fetch = async (url, opts) => {
      if (String(url).includes('/v1/get_res_privilege')) {
        const body = JSON.parse(opts.body);
        sentVip = body.vip;
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{
              relate_goods: [
                { quality: 'flac', privilege: 10, info: { bitrate: 960, filesize: 31000000, extname: 'flac' } },
                { quality: 'high', privilege: 10, info: { bitrate: 1920, filesize: 64000000, extname: 'flac' } },
                { quality: 'super', privilege: 10, info: { bitrate: 11289, filesize: 280000000, extname: 'dff' } },
              ],
            }],
          }),
        };
      }
      throw new Error('unexpected url: ' + url);
    };
    const mod = await import('../index.js?vip=' + Date.now());
    const list = await mod.qualities({ id: 'deadbeef000000000000000000000001:123:456:200' });
    const byId = Object.fromEntries(list.map((x) => [x.id, x]));
    assert.equal(sentVip, 1);
    assert.equal(byId.lossless.available, true);
    assert.equal(byId.hires.available, true);
    assert.equal(byId.super, undefined);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('road-2 tracker uses per-tier 320k hash from relate_goods instead of downgrading to 128k', async () => {
  setupHost();
  const realFetch = globalThis.fetch;
  const h128 = 'deadbeef000000000000000000000001';
  const h320 = 'cafebabe000000000000000000000320';
  const requestedHashes = [];
  try {
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes('/v1/get_res_privilege')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{
              relate_goods: [
                { quality: '128', hash: h128, privilege: 0, info: { bitrate: 128, filesize: 3100000, extname: 'mp3' } },
                { quality: '320', hash: h320, privilege: 0, info: { bitrate: 320, filesize: 7760000, extname: 'mp3' } },
              ],
            }],
          }),
        };
      }
      if (u.includes('/v5/url')) {
        return { status: 200, text: async () => JSON.stringify({ status: 0, errcode: 20018 }) };
      }
      if (u.includes('/i/v2/?cmd=25')) {
        const hash = new URL(u).searchParams.get('hash');
        requestedHashes.push(hash);
        if (hash === h320) {
          return {
            status: 200,
            text: async () => JSON.stringify({
              status: 1,
              url: 'https://sharefs.kugou.com/real320.mp3',
              extName: 'mp3',
              bitRate: 320000,
              fileSize: 7760000,
            }),
          };
        }
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            url: 'https://sharefs.kugou.com/fallback128.mp3',
            extName: 'mp3',
            bitRate: 128000,
            fileSize: 3100000,
          }),
        };
      }
      if (u.includes('sharefs.kugou.com') && opts?.headers?.Range) {
        return { status: 206 };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?road2=' + Date.now());
    const st = await mod.stream({ id: h128 + '|123|456|200', quality: 'high' });
    assert.equal(requestedHashes[0], h320);
    assert.equal(st.quality, 'high');
    assert.equal(st.bitRate, 320000);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('plugin.json no longer requests music.163.com or neteaseFallback setting, and playlist leaves uncopyrighted tracks for host cross-source fallback', async () => {
  const m = JSON.parse(fs.readFileSync(path.join(ROOT, 'plugin.json'), 'utf8'));
  assert.deepEqual(m.permissions.network, ['*.kugou.com', '*.weixin.qq.com']);
  assert.equal(m.settings.some((s) => s.key === 'neteaseFallback'), false);

  const hashUnavail = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const storage = { token: 'tok', userid: '10001' };
  setupHost(storage, {});
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('music.163.com')) throw new Error('must not contact music.163.com: ' + u);
      if (u.includes('/v3/get_list_info')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: [{ name: 'My List', count: 1 }] }) };
      }
      if (u.includes('/pubsongs/v2/get_other_list_file_nofilt')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { count: 1, songs: [{ fileid: 101 }] } }) };
      }
      if (u.includes('/v4/get_list_all_file_v3')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: { count: 1, info: [{ fileid: 101, hash: hashUnavail, name: '周杰伦 - 晴天.mp3', timelen: 269000 }] },
          }),
        };
      }
      if (u.includes('/v2/get_res_privilege/lite')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: [] }) };
      }
      if (u.includes('/v4/get_list_info') || u.includes('/v7/get_all_list')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { info: [] } }) };
      }
      throw new Error('unexpected url: ' + u);
    };

    const mod = await import('../index.js?no-nefb=' + Date.now());
    const pl = await mod.playlist({ id: 'collection_3_10001_2_0' });
    assert.equal(pl.tracks.length, 1);
    assert.equal(pl.tracks[0].unavailable, true);
    assert.equal(pl.tracks[0].fallback, undefined);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('addToPlaylist supports externalTracks from any source and backwards-compatible explicit legacy entries', async () => {
  const m = JSON.parse(fs.readFileSync(path.join(ROOT, 'plugin.json'), 'utf8'));
  assert.equal(m.acceptExternalTracks, true);

  const hashLegacy = 'cccccccccccccccccccccccccccccccc';
  const storage = {
    token: 'tok',
    userid: '10001',
    neteaseFallback: {
      [hashLegacy]: { source: 'netease', id: 186099, name: '夜曲', artist: '周杰伦', cover: 'https://p1.music.126.net/yequ.jpg', duration: 226000, explicit: true, at: Date.now() },
    },
  };
  setupHost(storage, {});
  const realFetch = globalThis.fetch;
  const addPayloads = [];
  const expectedExtHash = crypto.createHash('md5').update('multisource:qq:001xyz').digest('hex');

  try {
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes('music.163.com')) throw new Error('must not contact music.163.com: ' + u);
      if (u.includes('/cloudlist.service/v6/add_song')) {
        addPayloads.push(JSON.parse(opts.body));
        return { status: 200, text: async () => JSON.stringify({ status: 1, code: 1 }) };
      }
      if (u.includes('/v3/get_list_info')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: [{ name: 'ACG', count: 1 }] }) };
      }
      if (u.includes('/pubsongs/v2/get_other_list_file_nofilt')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { count: 1, songs: [{ fileid: 501 }] } }) };
      }
      if (u.includes('/v4/get_list_all_file_v3')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              count: 1,
              info: [{ fileid: 501, hash: expectedExtHash.toUpperCase(), name: '周杰伦 - 晴天.mp3', timelen: 269000 }],
            },
          }),
        };
      }
      if (u.includes('/v4/get_list_info') || u.includes('/v7/get_all_list')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { info: [] } }) };
      }
      throw new Error('unexpected url: ' + u);
    };

    const mod = await import('../index.js?extadd=' + Date.now());

    // Add a track from another installed plugin (multisource/QQ) directly into a Kugou playlist.
    await mod.addToPlaylist({
      id: 'collection_3_10001_79_0',
      trackIds: [],
      externalTracks: [{
        source: 'multisource',
        id: 'qq:001xyz',
        name: '晴天',
        artists: ['周杰伦'],
        album: '叶惠美',
        albumId: '18905',
        duration: 269000,
        imageUrl: 'http://y.gtimg.cn/qingtian.jpg',
      }],
    });

    assert.equal(addPayloads.length, 1);
    assert.equal(addPayloads[0].listid, 79);
    assert.equal(addPayloads[0].data[0].name, '周杰伦 - 晴天.mp3');
    assert.equal(addPayloads[0].data[0].hash, expectedExtHash.toUpperCase());
    assert.equal(addPayloads[0].data[0].timelen, 269000);
    assert.equal(globalThis.host.storage.get('externalTracks')[expectedExtHash].source, 'multisource');

    // Reading the playlist back restores cover + fallback without any external network calls.
    const pl = await mod.playlist({ id: 'collection_3_10001_79_0' });
    assert.equal(pl.tracks.length, 1);
    assert.equal(pl.tracks[0].unavailable, undefined);
    assert.deepEqual(pl.tracks[0].fallback, { source: 'multisource', id: 'qq:001xyz' });
    assert.equal(pl.tracks[0].album.imageUrl, 'https://y.gtimg.cn/qingtian.jpg');
    assert.equal(pl.tracks[0].album.name, '叶惠美');
    assert.equal(pl.tracks[0].album.id, '18905');

    // Adding an existing explicit legacy entry succeeds without playInfo call.
    await mod.addToPlaylist({
      id: 'collection_3_10001_79_0',
      trackIds: [hashLegacy + '|0|0|226'],
    });
    assert.equal(addPayloads.length, 2);
    assert.equal(addPayloads[1].data[0].name, '周杰伦 - 夜曲');
    assert.equal(addPayloads[1].data[0].hash, hashLegacy.toUpperCase());
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('played() respects reportPlayback setting toggle', async () => {
  const realFetch = globalThis.fetch;
  const uploaded = [];
  try {
    globalThis.fetch = async (url, opts) => {
      if (String(url).includes('/playhistory/v1/upload_songs')) {
        uploaded.push(JSON.parse(opts.body));
        return { status: 200, text: async () => JSON.stringify({ status: 1 }) };
      }
      throw new Error('unexpected url: ' + url);
    };

    const mod = await import('../index.js?played=' + Date.now());
    // Disabled ("" as saved by host when toggled off): must NOT upload.
    setupHost({ token: 'tok', userid: '10001' }, { reportPlayback: '' });
    await mod.played({ id: 'deadbeef000000000000000000000001|123|456|200' });
    assert.equal(uploaded.length, 0);

    // Enabled ("true"): uploads normally.
    setupHost({ token: 'tok', userid: '10001' }, { reportPlayback: 'true' });
    await mod.played({ id: 'deadbeef000000000000000000000001|123|456|200' });
    assert.equal(uploaded.length, 1);
    assert.equal(uploaded[0].songs[0].mxid, 456);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('search() keeps Privilege=5 no-copyright tracks marked unavailable and qualities() marks privilege=5 unavailable', async () => {
  setupHost();
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/v2/search/song')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              total: 2,
              lists: [
                { SongName: '有版权歌', SingerName: '歌手A', FileHash: '11111111111111111111111111111111', Duration: 200, Privilege: 0 },
                { SongName: '无版权歌', SingerName: '歌手B', FileHash: '22222222222222222222222222222222', Duration: 210, Privilege: 5 },
              ],
            },
          }),
        };
      }
      if (u.includes('/v1/get_res_privilege')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{
              relate_goods: [
                { quality: '128', privilege: 5, info: { bitrate: 128, filesize: 3200000, extname: 'mp3' } },
              ],
            }],
          }),
        };
      }
      throw new Error('unexpected url: ' + u);
    };

    const mod = await import('../index.js?nocopy=' + Date.now());
    const res = await mod.search({ query: '歌', kind: 'tracks', offset: 0 });
    assert.equal(res.tracks.length, 2);
    assert.equal(res.tracks[0].unavailable, undefined);
    assert.equal(res.tracks[1].name, '无版权歌');
    assert.equal(res.tracks[1].unavailable, true);

    const qs = await mod.qualities({ id: '22222222222222222222222222222222|0|0|210' });
    const std = qs.find((x) => x.id === 'standard');
    assert.equal(std.available, false);
    assert.equal(std.reason, '暂无版权');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('comments() parses hot/new Kugou comments with replyCount/previews, commentReplies() fetches floor, and trackStats() uses mixsongid', async () => {
  setupHost({ token: 'tok', userid: '10001' });
  const realFetch = globalThis.fetch;
  const hash = 'b3a52a7a958bf0aed0ebfba2e9a818b7';
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/r/v1/rank/topliked')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            combine_count: 714706,
            list: [{
              id: '315129160',
              content: '虽然叫晴天，但整个故事都在下雨',
              user_id: 766146941,
              user_name: '斯蒂芬梅西',
              user_pic: 'http://imge.kugou.com/avatar.jpg',
              addtimestamp: 1528503522,
              special_child_id: '20505418',
              reply_num: 2198,
              like: { likenum: 122576, haslike: false },
              replys: [{
                id: '519944657',
                content: '神回复预览',
                user_id: 111,
                user_name: 'Jay',
                addtimestamp: 1591362041,
                like: { likenum: 18011, haslike: false },
              }],
            }],
          }),
        };
      }
      if (u.includes('commentsv2/getCommentWithLike')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            count: 279528,
            list: [{
              id: '1282718789',
              content: '最新评论',
              user_id: 2016113374,
              user_name: '辛弃疾',
              user_pic: 'http://imge.kugou.com/a2.jpg',
              addtime: '2026-12-24 23:44:34',
              like: { count: 9, haslike: true },
              pid: 1,
              puser: '原评',
              pcontent: '原评论内容',
            }],
          }),
        };
      }
      if (u.includes('/mcomment/v1/hot_replylist')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            comments_num: 2198,
            list: [{
              id: '519944657',
              content: '楼层回复',
              user_id: 111,
              user_name: 'Jay',
              addtimestamp: 1591362041,
              like: { likenum: 18011, haslike: false },
              pid: 99,
              puser: '楼内乙',
              pcontent: '被回复的楼内评论',
            }],
          }),
        };
      }
      if (u.includes('/count/v1/audio/mget_collect')) {
        return {
          status: 200,
          text: async () => JSON.stringify({ status: 1, data: { list: [{ mixsongid: 945333454, count: 53458 }] } }),
        };
      }
      if (u.includes('comments%2Fgetcommentsnum') || u.includes('comments/getcommentsnum')) {
        return {
          status: 200,
          text: async () => JSON.stringify({ [hash]: 714706 }),
        };
      }
      if (u.includes('/v3/get_list_info')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: [{ name: '国风', count: 1 }] }) };
      }
      if (u.includes('/pubsongs/v2/get_other_list_file_nofilt')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              count: 1,
              songs: [{
                hash: hash.toUpperCase(),
                name: '兰音Reine - 簪花记',
                album_id: '193060224',
                albuminfo: { name: '汀兰欲飞', id: 193060224 },
                audio_id: 636235701,
                mixsongid: 945333454,
                timelen: 208000,
              }],
            },
          }),
        };
      }
      if (u.includes('/v7/get_all_list')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { info: [] } }) };
      }
      throw new Error('unexpected url: ' + u);
    };

    const mod = await import('../index.js?cmt2=' + Date.now());
    const pl = await mod.playlist({ id: 'collection_3_10001_5_0' });
    assert.equal(pl.tracks[0].album.name, '汀兰欲飞');
    assert.equal(pl.tracks[0].album.id, '193060224');
    assert.equal(pl.tracks[0].id, hash + '|193060224|945333454|208');

    const hot = await mod.comments({ id: pl.tracks[0].id, sort: 'hot', offset: 0 });
    assert.equal(hot.total, 279528);
    assert.equal(hot.comments[0].likes, 122576);
    assert.equal(hot.comments[0].replyCount, 2198);
    assert.equal(hot.comments[0].context, '20505418');
    assert.equal(hot.comments[0].replies[0].text, '神回复预览');

    const floor = await mod.commentReplies({ id: pl.tracks[0].id, commentId: '315129160', offset: 0, context: '20505418' });
    assert.equal(floor.total, 2198);
    assert.equal(floor.comments[0].text, '楼层回复');
    assert.equal(floor.comments[0].replyTo.user.name, '楼内乙');

    const latest = await mod.comments({ id: pl.tracks[0].id, sort: 'new', offset: 0 });
    assert.equal(latest.total, 279528);
    assert.equal(latest.comments[0].replyTo.user.name, '原评');

    const stats = await mod.trackStats({ id: pl.tracks[0].id });
    assert.deepEqual(stats, { likes: 53458, comments: 279528 });
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('comments advance pages via cursor even on short pages, and albumComments/albumCommentReplies use album code', async () => {
  setupHost({});
  const realFetch = globalThis.fetch;
  const seenUrls = [];
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      seenUrls.push(u);
      if (u.includes('r/v1/rank/topliked') && u.includes('94f1792ced1df89aa68a7939eaf2efca')) {
        const parsed = new URL(u);
        const p = Number(parsed.searchParams.get('p'));
        assert.equal(parsed.searchParams.get('childrenid'), '960327');
        if (p === 1) {
          return {
            status: 200,
            text: async () => JSON.stringify({
              err_code: 0,
              count: 1802,
              list: [{ id: 'al1', user_name: '乐迷A', content: '专辑热评1', addtimestamp: 1700000000, like: { likenum: 100 }, reply_num: 3 }],
            }),
          };
        }
        assert.equal(p, 2);
        return {
          status: 200,
          text: async () => JSON.stringify({
            err_code: 0,
            count: 1802,
            list: [{ id: 'al2', user_name: '乐迷B', content: '专辑热评2', addtimestamp: 1700000001, like: { likenum: 50 }, reply_num: 0 }],
          }),
        };
      }
      if (u.includes('/mcomment/v1/hot_replylist')) {
        const parsed = new URL(u);
        assert.equal(parsed.searchParams.get('code'), '94f1792ced1df89aa68a7939eaf2efca');
        assert.equal(parsed.searchParams.get('childrenid'), '960327');
        assert.equal(parsed.searchParams.get('tid'), 'al1');
        return {
          status: 200,
          text: async () => JSON.stringify({
            err_code: 0,
            comments_num: 3,
            list: [{ id: 'alr1', user_name: '回复者', content: '专辑楼中楼', addtimestamp: 1700000002, like: { likenum: 5 } }],
          }),
        };
      }
      throw new Error('unexpected url: ' + u);
    };

    const mod = await import('../index.js?alcmt=' + Date.now());
    const p1 = await mod.albumComments({ id: '960327', sort: 'hot', offset: 0 });
    assert.equal(p1.total, 1802);
    assert.equal(p1.more, true);
    assert.equal(p1.cursor, 'p2');
    assert.equal(p1.comments[0].replyCount, 3);

    const p2 = await mod.albumComments({ id: '960327', sort: 'hot', offset: 1, cursor: p1.cursor });
    assert.equal(p2.comments[0].id, 'al2');
    assert.equal(p2.cursor, 'p3');

    const floor = await mod.albumCommentReplies({ id: '960327', commentId: 'al1', offset: 0 });
    assert.equal(floor.total, 3);
    assert.equal(floor.comments[0].text, '专辑楼中楼');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('album fetches info and paginated tracks in parallel without touching external fallback APIs', async () => {
  setupHost({ token: 'tok', userid: '10001' }, {});
  const realFetch = globalThis.fetch;
  let maxAlbumInFlight = 0;
  let curAlbumInFlight = 0;
  try {
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes('music.163.com')) throw new Error('must not contact music.163.com: ' + u);
      if (u.includes('/kmr/v2/albums') || u.includes('/v1/album_audio/lite')) {
        curAlbumInFlight++;
        maxAlbumInFlight = Math.max(maxAlbumInFlight, curAlbumInFlight);
        await sleep(30);
        curAlbumInFlight--;
        if (u.includes('/kmr/v2/albums')) {
          return { status: 200, text: async () => JSON.stringify({ status: 1, data: [{ album_id: 1, album_name: '大专辑' }] }) };
        }
        const body = JSON.parse(opts.body || '{}');
        const page = Number(body.page || 1);
        const songs = Array.from({ length: page === 3 ? 20 : 50 }, (_, i) => ({
          hash: String(page * 100 + i).padStart(32, '0'),
          songname: 'Track ' + page + '-' + i,
          author_name: 'Artist',
          timelen: 180000,
        }));
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { total: 120, songs } }) };
      }
      throw new Error('unexpected url: ' + u);
    };

    const mod = await import('../index.js?fast=' + Date.now());
    const al = await mod.album({ id: '1' });
    assert.equal(al.tracks.length, 120);
    assert.ok(maxAlbumInFlight >= 2, `expected parallel album requests, max in-flight=${maxAlbumInFlight}`);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('hot comments fall back to getCommentWithLike when topliked returns empty', async () => {
  setupHost({}, {});
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('r/v1/rank/topliked')) {
        return {
          status: 200,
          text: async () => JSON.stringify({ list: [], combine_count: 0, count: 0 }),
        };
      }
      if (u.includes('r=commentsv2/getCommentWithLike')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            combine_count: 3,
            count: 3,
            list: [
              { id: '1', content: '沙发', user_name: 'A', addtime: '2026-10-01 10:00:00', like: { likenum: 1 } },
              { id: '2', content: '超好听', user_name: 'B', addtime: '2026-10-02 10:00:00', like: { likenum: 5 } },
              { id: '3', content: '打卡', user_name: 'C', addtime: '2026-10-03 10:00:00', like: { likenum: 0 } },
            ],
          }),
        };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?hotfb=' + Date.now());
    const hash = '11111111111111111111111111111111';
    const res = await mod.comments({ id: hash + '|0|0|157', sort: 'hot' });
    assert.equal(res.total, 3);
    assert.equal(res.comments.length, 3);
    // Sorted by likes descending when falling back from empty topliked.
    assert.deepEqual(res.comments.map((c) => c.id), ['2', '1', '3']);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('multi-artist Kugou playlist entries strip leading artist prefix for clean titles', async () => {
  const hash1 = '22222222222222222222222222222222';
  const hash2 = '33333333333333333333333333333333';
  setupHost({ token: 'tok', userid: '10001' }, {});
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/v3/get_list_info')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: [{ name: '暖暖', count: 2 }] }) };
      }
      if (u.includes('/pubsongs/v2/get_other_list_file_nofilt')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              count: 2,
              songs: [
                {
                  hash: hash1.toUpperCase(),
                  name: '无限暖暖、FoldEcho - 亿万如此的星',
                  singerinfo: [{ id: 1, name: '无限暖暖' }, { id: 2, name: 'FoldEcho' }],
                  timelen: 157000,
                },
                {
                  hash: hash2.toUpperCase(),
                  name: 'River - Acoustic Version',
                  singerinfo: [{ id: 3, name: 'John' }],
                  timelen: 180000,
                },
              ],
            },
          }),
        };
      }
      if (u.includes('/v7/get_all_list')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { info: [] } }) };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?clean=' + Date.now());
    const pl = await mod.playlist({ id: 'collection_3_10001_5_0' });
    assert.equal(pl.tracks.length, 2);
    assert.equal(pl.tracks[0].name, '亿万如此的星');
    assert.equal(pl.tracks[1].name, 'River - Acoustic Version');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('daily recommendations expose a clickable playlist and load full track list', async () => {
  setupHost({ token: 'tok', userid: '10001' }, {});
  const realFetch = globalThis.fetch;
  let dailyCalls = 0;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/everyday_song_recommend')) {
        dailyCalls++;
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              cover_img_url: 'https://img.example.com/daily.jpg',
              song_list: [
                { hash: '44444444444444444444444444444444', songname: '日推一', author_name: '歌手甲', timelen: 200000 },
                { hash: '55555555555555555555555555555555', songname: '日推二', author_name: '歌手乙', timelen: 210000 },
              ],
            },
          }),
        };
      }
      if (u.includes('/rank/list') || u.includes('/v2/special_recommend')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: {} }) };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?daily=' + Date.now());
    const h = await mod.home();
    const dailyMode = h.sections.find((s) => s.style === 'modes').modes[0];
    assert.match(dailyMode.playlist, /^daily-recommendations-\d{4}-\d{2}-\d{2}$/);
    const pl = await mod.playlist({ id: dailyMode.playlist });
    assert.equal(pl.tracks.length, 2);
    assert.equal(pl.tracks[0].name, '日推一');
    assert.equal(pl.fixed, true);
    assert.equal(dailyCalls, 1, 'daily playlist should reuse fresh home cache');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('artistSongs supports hot/time sorting and pagination; artist loads all album pages and classifies singles', async () => {
  setupHost({ token: 'tok', userid: '10001' }, {});
  const realFetch = globalThis.fetch;
  const seenSorts = [];
  const seenAlbumPages = [];
  try {
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      const body = opts && opts.body ? JSON.parse(opts.body) : {};
      if (u.includes('/kmr/v3/author')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { author_id: 3520, author_name: '周杰伦' } }) };
      }
      if (u.includes('/kmr/v1/audio_group/author')) {
        seenSorts.push({ sort: body.sort, page: body.page, pagesize: body.pagesize });
        const prefix = body.sort === 2 ? '最新' : '热门';
        const songs = Array.from({ length: body.pagesize }, (_, i) => ({
          hash: String(body.sort * 1000 + body.page * 100 + i).padStart(32, '0'),
          audio_name: `${prefix}-${body.page}-${i}`,
          author_name: '周杰伦',
          timelen: 180000,
        }));
        return { status: 200, text: async () => JSON.stringify({ status: 1, total: 120, data: songs }) };
      }
      if (u.includes('/kmr/v1/author/albums')) {
        seenAlbumPages.push(body.page);
        const count = body.page === 2 ? 15 : 50;
        const data = Array.from({ length: count }, (_, i) => ({
          album_id: body.page * 100 + i,
          album_name: `Album ${body.page}-${i}`,
          publish_date: '2024-01-01',
          type: i === 0 && body.page === 1 ? '单曲专辑' : '录音室专辑',
        }));
        return { status: 200, text: async () => JSON.stringify({ status: 1, total: 65, data }) };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?artistall=' + Date.now());
    const ar = await mod.artist({ id: '3520' });
    assert.equal(ar.albums.length, 65);
    assert.deepEqual(seenAlbumPages.sort(), [1, 2]);
    assert.equal(ar.albums[0].kind, 'single');
    assert.equal(ar.albums[1].kind, 'album');

    const hotP1 = await mod.artistSongs({ id: '3520', sort: 'hot', offset: 0, limit: 50 });
    assert.equal(hotP1.total, 120);
    assert.equal(hotP1.more, true);
    assert.equal(hotP1.tracks[0].name, '热门-1-0');

    const newP2 = await mod.artistSongs({ id: '3520', sort: 'time', offset: 50, limit: 50 });
    assert.equal(newP2.total, 120);
    assert.equal(newP2.more, true);
    assert.equal(newP2.tracks[0].name, '最新-2-0');
    assert.ok(seenSorts.some((x) => x.sort === 2 && x.page === 2));
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('stream(hires) accepts quiet Hi-Res FLAC when /v5/url omits bitRate or bitrate < 1000k, and rejects silent downgrade to flac hash', async () => {
  const baseHash = '00c23b1c4b1a16edeb195234494bedb8';
  const flacHash = '9d25a37d7dc640bcecab61ca43883bb3';
  const hiresHash = '07d2d029adee56ba204a89c157b2e7cb';
  setupHost({ token: 'tok', userid: '10001' }, {});
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/v1/get_res_privilege')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{
              privilege: 10,
              relate_goods: [
                { quality: 'flac', level: 5, privilege: 10, hash: flacHash.toUpperCase(), info: { extname: 'flac', bitrate: 837, filesize: 20448522 } },
                { quality: 'high', level: 6, privilege: 10, hash: hiresHash.toUpperCase(), info: { extname: 'flac', bitrate: 869, filesize: 21231636 } },
              ],
            }],
          }),
        };
      }
      if (u.includes('/v5/url') && u.includes('quality=high')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            extName: 'flac',
            fileSize: 21231636,
            hash: hiresHash.toUpperCase(),
            url: ['http://cdn.kugou.test/hires.flac'],
          }),
        };
      }
      if (u === 'http://cdn.kugou.test/hires.flac') {
        return { status: 206, text: async () => '' };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?quiet-hires=' + Date.now());
    const tid = `${baseHash}|886273|19816397|195`;
    await mod.qualities({ id: tid });
    const st = await mod.stream({ id: tid, quality: 'hires' });
    assert.equal(st.quality, 'hires');
    assert.equal(st.size, 21231636);
    assert.equal(st.bitRate, 869000);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('Kugou covers return full-res original URL and 3-tier images set', async () => {
  setupHost({ token: 'tok', userid: '10001' }, {});
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/kmr/v2/albums')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{
              album_id: 15264742,
              album_name: '夏恋慕',
              sizable_cover: 'http://imge.kugou.com/stdmusic/{size}/20250101/20250101125602399565.jpg',
              authors: [{ author_id: 645644, author_name: 'kobasolo', sizable_avatar: 'http://singerimg.kugou.com/uploadpic/softhead/{size}/20260319/20260319101233443.jpg' }],
            }],
          }),
        };
      }
      if (u.includes('/v1/album_audio/lite')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              total: 1,
              songs: [{
                hash: '595C46C5496E57D9A94B2F5A9E86E1AE',
                songname: '夏恋慕',
                author_name: 'kobasolo',
                timelen: 267937,
                album_info: { id: 15264742, album_name: '夏恋慕', sizable_cover: 'http://imge.kugou.com/stdmusic/{size}/20250101/20250101125602399565.jpg' },
              }],
            },
          }),
        };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?hdcover=' + Date.now());
    const al = await mod.album({ id: '15264742' });
    assert.equal(al.album.imageUrl, 'https://imge.kugou.com/stdmusic/20250101/20250101125602399565.jpg');
    assert.deepEqual(al.album.images, {
      small: 'https://imge.kugou.com/stdmusic/240/20250101/20250101125602399565.jpg',
      medium: 'https://imge.kugou.com/stdmusic/480/20250101/20250101125602399565.jpg',
      large: 'https://imge.kugou.com/stdmusic/20250101/20250101125602399565.jpg',
    });
    assert.equal(al.album.artists[0].imageUrl, 'https://singerimg.kugou.com/uploadpic/softhead/20260319/20260319101233443.jpg');
    assert.equal(al.tracks[0].album.imageUrl, 'https://imge.kugou.com/stdmusic/20250101/20250101125602399565.jpg');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('tracks blocked only on Kugou Lite (old_hide / appid=3116) are unblocked via main-app appid=1005 privilege check', async () => {
  setupHost({ token: 'tok', userid: '10001' });
  const realFetch = globalThis.fetch;
  const h = 'bb76507dfb556a7e3203a45a0ed1393d';
  try {
    globalThis.fetch = async (url, init) => {
      const u = String(url);
      if (u.includes('/v2/search/song')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              total: 1,
              lists: [
                { SongName: '手紙~拝啓 十五の君へ~', SingerName: '大谷幸', AlbumID: 575543, FileHash: h, Duration: 197, Privilege: 5 },
              ],
            },
          }),
        };
      }
      if (u.includes('/v1/get_res_privilege')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{
              hash: h.toUpperCase(),
              privilege: 5,
              status: 0,
              old_hide: 1,
              relate_goods: [
                { quality: '128', privilege: 5, hash: h.toUpperCase(), info: { bitrate: 128, filesize: 3148748, extname: 'mp3' } },
                { quality: '320', privilege: 5, hash: '8EC0EF66F525B239F869B043A1E2AAE4', info: { bitrate: 320, filesize: 7871000, extname: 'mp3' } },
              ],
            }],
          }),
        };
      }
      if (u.includes('/v2/get_res_privilege/lite')) {
        const body = JSON.parse(init.body || '{}');
        assert.equal(body.appid, 1005);
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{
              hash: h.toUpperCase(),
              privilege: 0,
              status: 1,
              old_hide: 0,
              relate_goods: [
                { quality: '128', privilege: 0, hash: h.toUpperCase(), info: { bitrate: 128, filesize: 3148748, extname: 'mp3' } },
                { quality: '320', privilege: 0, hash: '8EC0EF66F525B239F869B043A1E2AAE4', info: { bitrate: 320, filesize: 7871000, extname: 'mp3' } },
              ],
            }],
          }),
        };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?oldhide=' + Date.now());
    const res = await mod.search({ query: '手紙', kind: 'tracks', offset: 0 });
    assert.equal(res.tracks.length, 1);
    assert.equal(res.tracks[0].unavailable, undefined);

    const qs = await mod.qualities({ id: h + '|575543|28367309|197' });
    assert.equal(qs.find((x) => x.id === 'standard').available, true);
    assert.equal(qs.find((x) => x.id === 'high').available, true);
    assert.equal(qs.find((x) => x.id === 'lossless').available, false);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('chorus() parses Kugou audio_climax timestamps', async () => {
  setupHost();
  const realFetch = globalThis.fetch;
  const h = 'b3a52a7a958bf0aed0ebfba2e9a818b7';
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/v1/audio_climax/audio')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{ start_time: '84170', end_time: '142170', timelength: '58000', hash: h.toUpperCase() }],
          }),
        };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?chorus=' + Date.now());
    const segs = await mod.chorus({ id: h + '|0|0|269' });
    assert.deepEqual(segs, [{ startTime: 84170, endTime: 142170 }]);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('force-added external placeholder tracks keep cover, album, and fallback even when Kugou returns ghost privilege or hash', async () => {
  const syntheticHash = 'd88e87abe74bfbd2dd40ab025e0eac65';
  const directHash = '7aef39237cbb8841dc7da220e91ce787';
  const ghostMissingHash = '99999999999999999999999999999999';
  const storage = {
    token: 'tok',
    userid: '10001',
    neteaseFallback: {
      [syntheticHash]: {
        source: 'netease',
        id: 2007733647,
        name: '精卫琵琶版',
        artist: 'Jakub狗子哥',
        album: '精卫',
        albumId: '156739918',
        cover: 'https://p1.music.126.net/JMXZKItFhfLZv3Qi0fXkow==/109951168236167201.jpg',
        duration: 144000,
        explicit: true,
        at: Date.now(),
      },
      [directHash]: {
        source: 'multisource',
        id: 'qq:001abc',
        name: '春水漾漾',
        artist: 'Hea2t',
        album: '春水漾漾',
        albumId: '360888006',
        cover: 'https://y.gtimg.cn/music/photo_new/T002R800x800M000001abc.jpg',
        duration: 134000,
        explicit: true,
        at: Date.now(),
      },
    },
  };
  setupHost(storage, { neteaseFallback: 'false' });
  const realFetch = globalThis.fetch;
  let privQueriedHashes = [];
  try {
    globalThis.fetch = async (url, init) => {
      const u = String(url);
      if (u.includes('/v3/get_list_info')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: [{ name: '国风', count: 3 }] }) };
      }
      if (u.includes('/pubsongs/v2/get_other_list_file_nofilt')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              count: 3,
              songs: [
                // Track 1: Kugou strips hash -> comes from cloudListMeta placeholderTrack (unavailable=true)
                { fileid: 101 },
                // Track 2: Kugou returns hash directly with privilege=0 (unavailable=undefined)
                { hash: directHash.toUpperCase(), name: 'Hea2t - 春水漾漾.mp3', privilege: 0, timelen: 134000 },
                // Track 3: Unknown purged hash without explicit fallback -> main-app returns ghost status=1/filesize=0
                { fileid: 103 },
              ],
            },
          }),
        };
      }
      if (u.includes('/v4/get_list_all_file_v3')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              count: 3,
              info: [
                { fileid: 101, hash: syntheticHash.toUpperCase(), name: 'Jakub狗子哥 - 精卫琵琶版.mp3', timelen: 144000 },
                { fileid: 103, hash: ghostMissingHash.toUpperCase(), name: '歌手 - 失效曲目.mp3', timelen: 180000 },
              ],
            },
          }),
        };
      }
      if (u.includes('/v2/get_res_privilege/lite')) {
        const body = JSON.parse(init.body || '{}');
        privQueriedHashes = (body.resource || []).map((r) => String(r.hash || '').toLowerCase());
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: privQueriedHashes.map((h) => ({
              hash: h.toUpperCase(),
              name: '',
              status: 1,
              privilege: 0,
              level: 0,
              quality: '',
              info: { duration: 0, filesize: 0, bitrate: 0, extname: '' },
              relate_goods: [],
            })),
          }),
        };
      }
      if (u.includes('/v7/get_all_list')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { info: [] } }) };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?placeholderCover=' + Date.now());
    const pl = await mod.playlist({ id: 'collection_3_10001_5_0' });
    assert.equal(pl.tracks.length, 3);

    // Explicit synthetic hash was NOT needlessly queried against Kugou main-app privilege API.
    assert.deepEqual(privQueriedHashes, [ghostMissingHash]);

    // Track 1 (placeholderTrack path) gets its NetEase cover, album, and fallback restored.
    const t1 = pl.tracks[0];
    assert.equal(t1.name, '精卫琵琶版');
    assert.equal(t1.unavailable, undefined);
    assert.equal(t1.album.name, '精卫');
    assert.equal(t1.album.id, '156739918');
    assert.equal(t1.album.imageUrl, 'https://p1.music.126.net/JMXZKItFhfLZv3Qi0fXkow==/109951168236167201.jpg');
    assert.equal(t1.album.images, undefined);
    assert.deepEqual(t1.fallback, { source: 'netease', id: '2007733647' });

    // Track 2 (direct hash with privilege=0 path) ALSO gets its cover, album, clean name, and non-NetEase fallback.
    const t2 = pl.tracks[1];
    assert.equal(t2.name, '春水漾漾');
    assert.equal(t2.album.name, '春水漾漾');
    assert.equal(t2.album.imageUrl, 'https://y.gtimg.cn/music/photo_new/T002R800x800M000001abc.jpg');
    assert.deepEqual(t2.fallback, { source: 'multisource', id: 'qq:001abc' });

    // Track 3 (ghost privilege response with filesize=0) remains unavailable instead of falsely unblocked.
    const t3 = pl.tracks[2];
    assert.equal(t3.unavailable, true);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('main-app appid=1005 backfills missing Kugou cover/album and unlocks status=3 concept-blocked Hi-Res streams', async () => {
  const baseHash = '3f616c941e4314e5cef5d18c937a7e0c';
  const hiresHash = '05f120cd23120b9a4c5c5a7493131025';
  setupHost({ token: 'tok', userid: '10001', dfid: 'df1', mid: 'mid1' }, {});
  const realFetch = globalThis.fetch;
  let sawMainV5 = false;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/v3/get_list_info')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: [{ name: '华语', count: 1 }] }) };
      }
      if (u.includes('/pubsongs/v2/get_other_list_file_nofilt')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { count: 1, songs: [{ fileid: 367 }] } }) };
      }
      if (u.includes('/v4/get_list_all_file_v3')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              count: 1,
              info: [{
                fileid: 367,
                hash: baseHash.toUpperCase(),
                name: '爱唱歌的朋友呀 - 梦的光点 (神兵小将主题曲).mp3',
                album_id: '41135346',
                mixsongid: 283859314,
                cover: '',
                albuminfo: { name: '', id: 0 },
                timelen: 231732,
              }],
            },
          }),
        };
      }
      if (u.includes('/v2/get_res_privilege/lite')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{
              hash: baseHash.toUpperCase(),
              album_id: '41135346',
              albumname: '阿蝉蝉的翻唱合集',
              status: 1,
              privilege: 0,
              info: {
                filesize: 3708177,
                bitrate: 128,
                image: 'http://imge.kugou.com/stdmusic/{size}/20201222/20201222101126706356.jpg',
              },
              relate_goods: [
                { quality: '128', hash: baseHash.toUpperCase(), privilege: 0, info: { bitrate: 128, filesize: 3708177, extname: 'mp3' } },
                { quality: 'high', hash: hiresHash.toUpperCase(), privilege: 0, info: { bitrate: 1677, filesize: 48595787, extname: 'flac' } },
              ],
            }],
          }),
        };
      }
      if (u.includes('/v5/url') && u.includes('appid=3116')) {
        return { status: 200, text: async () => JSON.stringify({ status: 3, priv_status: 0 }) };
      }
      if (u.includes('/v5/url') && u.includes('appid=1005')) {
        sawMainV5 = true;
        assert.ok(u.includes('album_id=41135346'));
        assert.ok(u.includes('album_audio_id=283859314'));
        assert.ok(u.includes('hash=' + hiresHash));
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            url: ['http://fsandroid.kugou.com/test-hires.flac'],
            bitRate: 1678000,
            extName: 'flac',
            fileSize: 48595787,
          }),
        };
      }
      if (u.includes('fsandroid.kugou.com/test-hires.flac')) {
        return { status: 206, text: async () => '' };
      }
      if (u.includes('/v7/get_all_list')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { info: [] } }) };
      }
      throw new Error('unexpected url: ' + u);
    };

    const mod = await import('../index.js?mainv5=' + Date.now());
    const pl = await mod.playlist({ id: 'collection_3_10001_25_0' });
    assert.equal(pl.tracks.length, 1);
    const t = pl.tracks[0];
    assert.equal(t.unavailable, undefined);
    assert.equal(t.album.name, '阿蝉蝉的翻唱合集');
    assert.equal(t.album.imageUrl, 'https://imge.kugou.com/stdmusic/20201222/20201222101126706356.jpg');
    assert.equal(t.album.images.small, 'https://imge.kugou.com/stdmusic/240/20201222/20201222101126706356.jpg');

    const st = await mod.stream({ id: t.id, quality: 'hires' });
    assert.equal(sawMainV5, true);
    assert.equal(st.quality, 'hires');
    assert.equal(st.bitRate, 1678000);
    assert.equal(st.type, 'flac');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('comments() extracts comment images and preserves image-only comments while ignoring badge icons', async () => {
  setupHost();
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('m.comment.service.kugou.com')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            count: 2,
            childrenid: '10086',
            list: [
              {
                id: '501',
                content: '',
                user_id: '10',
                user_name: '发图用户',
                user_pic: 'http://imge.kugou.com/kugouicon/165/u.jpg',
                addtimestamp: 1700000000,
                like: { likenum: 5, haslike: 0 },
                vinfo: { pic: 'http://imge.kugou.com/badge.png' },
                images: [
                  { url: 'https://cmtimgbssdl.cloud.kugou.com/pic1.jpg', width: 800, height: 600 },
                  { url: 'https://cmtimgbssdl.cloud.kugou.com/pic1.jpg', width: 800, height: 600 },
                  { url: 'https://cmtimgbssdl.cloud.kugou.com/pic2.gif', width: 200, height: 200 },
                ],
              },
            ],
          }),
        };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?cmtimg=' + Date.now());
    const page = await mod.comments({ id: 'HASH123|0|0|200', sort: 'hot', offset: 0 });
    assert.equal(page.comments.length, 1);
    assert.equal(page.comments[0].text, '');
    assert.deepEqual(page.comments[0].images, [
      'https://cmtimgbssdl.cloud.kugou.com/pic1.jpg',
      'https://cmtimgbssdl.cloud.kugou.com/pic2.gif',
    ]);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('signIn() supports interactive tab switching to SMS code and password login', async () => {
  const prompts = [];
  const events = [
    { type: 'tab', id: 'sms' },
    { type: 'action', id: 'sendCode', values: { mobile: '13800138000' } },
    { type: 'submit', values: { mobile: '13800138000', code: '654321' } },
  ];
  setupHost();
  globalThis.host.signInPrompt = (p = {}) => prompts.push(p);
  globalThis.host.signInWait = async () => events.shift() || { type: 'cancel' };
  const realFetch = globalThis.fetch;
  let sawSendCode = false;
  let sawVerifyCode = false;
  try {
    globalThis.fetch = async (url, opt) => {
      const u = String(url);
      if (u.includes('/v2/qrcode')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { qrcode: 'kg_qr_1' } }) };
      }
      if (u.includes('/v7/send_mobile_code')) {
        sawSendCode = true;
        const body = JSON.parse(opt.body);
        assert.equal(body.mobile, '13800138000');
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: {} }) };
      }
      if (u.includes('/v7/login_by_verifycode')) {
        sawVerifyCode = true;
        const body = JSON.parse(opt.body);
        assert.equal(body.mobile, '13*****0');
        assert.ok(body.pk && body.params);
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { token: 'kg_tok_sms', userid: '90001' } }) };
      }
      if (u.includes('playlist/info') || u.includes('collection_3_')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: [{ list_create_username: '酷狗短信用户', create_user_pic: '' }] }) };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?multilogin=' + Date.now());
    const acct = await mod.signIn();
    assert.equal(sawSendCode, true);
    assert.equal(sawVerifyCode, true);
    assert.equal(acct.id, '90001');
    assert.ok(prompts.some((p) => Array.isArray(p.tabs) && p.tabs.map((t) => t.id).join(',') === 'qr,wx,sms,password'));
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('trackStats() matches lowercase comment count key for uppercase Kugou hash', async () => {
  setupHost();
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('mget_collect')) {
        return { status: 200, text: async () => JSON.stringify({ status: 1, data: { list: [{ count: 12345 }] } }) };
      }
      if (u.includes('getcommentsnum')) {
        return { status: 200, text: async () => JSON.stringify({ b3a52a7a958bf0aed0ebfba2e9a818b7: 714884 }) };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?statslow=' + Date.now());
    const st = await mod.trackStats({ id: 'B3A52A7A958BF0AED0EBFBA2E9A818B7|0|32100650|269' });
    assert.equal(st.likes, 12345);
    assert.equal(st.comments, 714884);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('reorderPlaylists() calls /v1/modify_list_sort for created and collected groups while keeping fixed lists first', async () => {
  setupHost({ token: 'tok', userid: '10001', dfid: 'df1', mid: 'mid1' }, {});
  const realFetch = globalThis.fetch;
  const calls = [];
  try {
    globalThis.fetch = async (url, opt = {}) => {
      const u = String(url);
      if (u.includes('/v7/get_all_list')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              total_ver: 42,
              info: [
                { listid: 2, type: 0, is_def: 2, name: '我喜欢' },
                { listid: 10, type: 0, is_def: 0, name: '自建A' },
                { listid: 20, type: 0, is_def: 0, name: '自建B' },
                { listid: 30, type: 1, is_def: 0, name: '收藏A' },
                { listid: 40, type: 1, is_def: 0, name: '收藏B' },
              ],
            },
          }),
        };
      }
      if (u.includes('/v1/modify_list_sort')) {
        calls.push({ url: u, method: opt.method });
        const raw = JSON.stringify({ status: 1, error_code: 0 });
        return {
          status: 200,
          text: async () => raw,
          arrayBuffer: async () => new TextEncoder().encode(raw).buffer,
        };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?reorderpl=' + Date.now());
    await mod.reorderPlaylists({
      ids: ['collection_3_10001_20_0', 'collection_3_10001_10_0'],
      mine: true,
    });
    await mod.reorderPlaylists({
      ids: ['collection_3_10001_40_0', 'collection_3_10001_30_0'],
      mine: false,
    });
    assert.equal(calls.length, 2);
    assert.ok(calls[0].url.includes('/v1/modify_list_sort'));
    assert.ok(calls[1].url.includes('/v1/modify_list_sort'));
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('playlists() sorts Kugou cloud lists by server sort field instead of listid order', async () => {
  setupHost({ token: 'tok', userid: '10001', dfid: 'df1', mid: 'mid1' }, {});
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('/v7/get_all_list')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              total_ver: 99,
              info: [
                { listid: 1, type: 0, is_def: 1, sort: 0, name: '默认收藏', pic: 'https://img/1.jpg' },
                { listid: 2, type: 0, is_def: 2, sort: 1, name: '我喜欢', pic: 'https://img/2.jpg' },
                { listid: 4, type: 0, is_def: 0, sort: 3, name: 'ACG', pic: 'https://img/4.jpg' },
                { listid: 5, type: 0, is_def: 0, sort: 4, name: '国风', pic: 'https://img/5.jpg' },
                { listid: 8, type: 0, is_def: 0, sort: 2, name: '(づ￣ 3￣)づ', pic: 'https://img/8.jpg' },
                { listid: 30, type: 1, is_def: 0, sort: 1, name: '收藏B', pic: 'https://img/30.jpg' },
                { listid: 40, type: 1, is_def: 0, sort: 0, name: '收藏A', pic: 'https://img/40.jpg' },
              ],
            },
          }),
        };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?sortpl=' + Date.now());
    const list = await mod.playlists();
    assert.deepEqual(
      list.filter((p) => p.mine).map((p) => p.name),
      ['默认收藏', '我喜欢', '(づ￣ 3￣)づ', 'ACG', '国风'],
    );
    assert.deepEqual(
      list.filter((p) => !p.mine).map((p) => p.name),
      ['收藏A', '收藏B'],
    );
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('clearCache moves playlistCovers to unified host.cache, preserves explicit externalTracks, and keeps auth intact', async () => {
  const storage = {
    token: 'tok-keep',
    userid: '10001',
    playlistCovers: { oldPl: 'https://img/old.jpg' },
    neteaseFallback: {
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa': { source: 'netease', id: '999', explicit: true, name: 'KeepMe' },
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb': { source: 'netease', id: '888', name: 'DropLegacyAutoFallback' },
    },
  };
  setupHost(storage, {});
  const cacheFiles = new Map();
  globalThis.host.cache = {
    invalidate: () => {},
    readText: (name) => (cacheFiles.has(name) ? cacheFiles.get(name) : null),
    write: (name, text) => { cacheFiles.set(name, String(text)); },
    remove: (name) => { cacheFiles.delete(name); },
    clear: () => { cacheFiles.clear(); },
  };
  const mod = await import('../index.js?clearcache=' + Date.now());
  const res = await mod.clearCache();
  assert.equal(res.cleared, true);
  assert.equal(cacheFiles.size, 0);
  assert.equal(globalThis.host.storage.get('playlistCovers'), null);
  assert.equal(globalThis.host.storage.get('neteaseFallback'), null);
  assert.equal(globalThis.host.storage.get('token'), 'tok-keep');
  assert.equal(globalThis.host.storage.get('userid'), '10001');
  const ext = globalThis.host.storage.get('externalTracks');
  assert.ok(ext && ext['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']);
  assert.equal(ext['bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'], undefined);
});

test('addToPlaylist persists artistItems with IDs and playlist() restores them while overriding bogus Kugou album metadata', async () => {
  const storage = { token: 'tok', userid: '10001' };
  setupHost(storage, {});
  const realFetch = globalThis.fetch;
  let savedHash = '';
  try {
    globalThis.fetch = async (url, opt = {}) => {
      const u = String(url);
      if (u.includes('/v3/get_list_info')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: [{ global_collection_id: 'collection_3_10001_5_0', name: '国风', count: 1 }],
          }),
        };
      }
      if (u.includes('/v7/get_all_list')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: { info: [{ listid: 5, type: 0, is_def: 0, name: '国风', count: 1 }] },
          }),
        };
      }
      if (u.includes('/cloudlist.service/v6/add_song')) {
        const body = JSON.parse(opt.body || '{}');
        savedHash = String(body.data[0].hash || '').toLowerCase();
        return { status: 200, text: async () => JSON.stringify({ status: 1, error_code: 0 }) };
      }
      if (u.includes('/pubsongs/v2/get_other_list_file_nofilt')) {
        return {
          status: 200,
          text: async () => JSON.stringify({
            status: 1,
            data: {
              count: 1,
              songs: [{
                hash: savedHash.toUpperCase(),
                name: 'WrongArtist - WrongTitle.mp3',
                album_id: 999999,
                albuminfo: { id: 999999, name: 'WrongAlbum' },
                timelen: 144000,
              }],
            },
          }),
        };
      }
      throw new Error('unexpected url: ' + u);
    };
    const mod = await import('../index.js?extartists=' + Date.now());
    await mod.addToPlaylist({
      id: 'collection_3_10001_5_0',
      trackIds: [],
      externalTracks: [{
        source: 'netease',
        id: '2007733647',
        name: '精卫琵琶版',
        artists: ['Jakub狗子哥'],
        artistItems: [{ id: '32977699', name: 'Jakub狗子哥' }],
        album: '精卫',
        albumId: '156739918',
        duration: 144000,
        imageUrl: 'https://p1.music.126.net/cover.jpg',
      }],
    });
    const pl = await mod.playlist({ id: 'collection_3_10001_5_0' });
    assert.equal(pl.tracks.length, 1);
    const tr = pl.tracks[0];
    assert.equal(tr.name, '精卫琵琶版');
    assert.deepEqual(tr.fallback, { source: 'netease', id: '2007733647' });
    assert.deepEqual(tr.artists, [{ id: '32977699', name: 'Jakub狗子哥', imageUrl: '' }]);
    assert.equal(tr.album.id, '156739918');
    assert.equal(tr.album.name, '精卫');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('cache migration never drops explicit aliases if storage refuses a write', async () => {
  const aliases = { abc: { explicit: true, id: '123' } };
  setupHost({ neteaseFallback: aliases });
  host.storage.set = () => { throw Error('storage is full'); };
  const mod = await import('../index.js?migration-failed');
  await assert.rejects(mod.clearCache(), /storage is full/);
  assert.deepEqual(host.storage.get('neteaseFallback'), aliases);
});

test('cover eviction uses access order even for numeric IDs and after reload', async () => {
  setupHost();
  let saved;
  host.cache = { readText: () => saved, write: (_, text) => { saved = text; } };
  const code = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8') + '\nexport { rememberPlaylistCover, playlistCoverMap };';
  const load = (id) => import('data:text/javascript;base64,' + Buffer.from(code).toString('base64') + '#' + id);
  const m = await load(1);
  for (let i = 2; i <= 501; i++) m.rememberPlaylistCover(i, 'a');
  m.rememberPlaylistCover(2, 'a');
  (await load(2)).rememberPlaylistCover(1, 'b');
  const result = (await load(3)).playlistCoverMap();
  const covers = result instanceof Map ? Object.fromEntries(result) : result;
  assert.equal(covers[1], 'b');
  assert.equal(covers[2], 'a');
  assert.equal(covers[3], undefined);
  assert.equal(Object.keys(covers).length, 500);
});

test('migration commits the merged aliases in one replacement when supported', async () => {
  setupHost({ neteaseFallback: { ABC: { explicit: true, id: '1' } }, externalTracks: { def: { explicit: true, id: '2' } } });
  const { set, remove } = host.storage;
  let replacements = 0;
  host.storage.replace = (from, to, value) => {
    assert.equal(from, 'neteaseFallback');
    assert.equal(to, 'externalTracks');
    replacements++;
    set(to, value);
    remove(from);
  };
  host.storage.set = () => { throw Error('temporary duplicate would exceed quota'); };
  const mod = await import('../index.js?atomic-migration');
  await mod.clearCache();
  assert.equal(replacements, 1);
  assert.equal(host.storage.get('neteaseFallback'), null);
  assert.deepEqual(Object.keys(host.storage.get('externalTracks')).sort(), ['abc', 'def']);
});

test('matching search skips batch privilege calls and preserves short durations and groups', async () => {
  setupHost();
  const saved = globalThis.fetch;
  const calls = [];
  try {
    globalThis.fetch = async (url, options) => {
      calls.push(options);
      return { status: 200, text: async () => JSON.stringify({ status: 1, data: { total: 70, lists: [
        { FileHash: 'a'.repeat(32), SongName: 'Intro', SingerName: 'AC/DC', timelen: 6500, Privilege: 5, track_no: 4, disc_no: 2 },
        { FileHash: 'b'.repeat(32), SongName: 'Outro', Duration: 6 },
      ] } }) };
    };
    const mod = await import('../index.js?catalog=' + Date.now());
    const res = await mod.search({ query: 'Intro', matching: true, deadline: Date.now() + 1000 });
    assert.equal(calls.length, 1);
    assert.ok(calls[0].signal);
    assert.equal(res.nextOffset, 30);
    assert.deepEqual(res.tracks.map(t => t.duration), [6500, 6000]);
    const t = res.tracks[0];
    assert.deepEqual([t.trackNo, t.disc, t.artists.map(a => a.name)], [4, 2, ['AC/DC']]);
    await assert.rejects(mod.search({ query: 'Intro', matching: true, deadline: Date.now() - 1 }));
    assert.equal(calls.length, 1);
  } finally { globalThis.fetch = saved; }
});

test('matching rejects missing and processed-only tiers and cancels the privilege recheck', async () => {
  setupHost();
  const original = globalThis.fetch;
  const params = { id: 'deadbeef000000000000000000000001:123:456:200', matching: true };
  try {
    const mod = await import('../index.js');
    globalThis.fetch = async () => { throw new Error('offline'); };
    await assert.rejects(mod.qualities(params));
    const reply = (data) => ({ status: 200, text: async () => JSON.stringify({ status: 1, data: [data] }) });
    const controller = new AbortController();
    let followUp;
    globalThis.fetch = async (url, opts) => {
      if (String(url).includes('/v2/')) followUp = opts.signal;
      return reply({ privilege: 5 });
    };
    await assert.rejects(mod.qualities({ ...params, signal: controller.signal }));
    controller.abort();
    assert.equal(followUp?.aborted, true);
    globalThis.fetch = async () => reply({ relate_goods: [{ quality: 'viper_tape', privilege: 0 }] });
    await assert.rejects(mod.qualities(params));
  } finally { globalThis.fetch = original; }
});

test('a missing public page cannot confirm deletion or hide rows in an owned list', async (t) => {
  setupHost({ token: 'test', userid: '10001' });
  const mod = await import('../index.js?empty-list');
  const id = 'collection_3_10001_73_0';
  const hash = 'b'.repeat(32);
  let count = 1, deleted = 0, readable = true;
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const path = new URL(url).pathname;
    const reply = (data, status = 1) => ({ status: 200, text: async () => JSON.stringify({status,data}) });
    if (path === '/v3/get_list_info') return reply([{name:'Scratch',count}]);
    if (path.endsWith('/get_other_list_file_nofilt')) return reply(null, 0);
    if (path === '/v4/get_list_all_file_v3') {
      if (!readable) return reply(null, 0);
      const row = {fileid:313, name:'Test - Cue.mp3', hash, timelen:44000, cover:'https://example.com/a.jpg'};
      return reply({count,info:count?[row]:null});
    }
    if (path === '/v4/delete_songs') {
      assert.deepEqual(JSON.parse(init.body).data,[{fileid:313}]);
      count=0;
      deleted++;
      return reply({});
    }
    return reply({});
  });
  const page=await mod.playlist({id});
  assert.equal(page.tracks.length,1);
  assert.equal(page.tracks[0].name,'Cue');
  await mod.removeFromPlaylist({id,trackIds:[page.tracks[0].id]});
  assert.equal(deleted,1);
  assert.equal((await mod.playlist({id})).tracks.length,0);
  readable=false;
  await assert.rejects(mod.playlist({id}));
  await assert.rejects(mod.playlist({id:'collection_3_10002_73_0'}));
});

test('track stats use the native latest total including zero, never a hot subset', async () => {
  setupHost();
  const original = globalThis.fetch;
  const id = '5e24d6f39954760386d3e0331c3c235a|0|204522080|43';
  let count = 0, legacy = 0, previews = 0;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      let body = {};
      if (u.includes('getCommentWithLike')) {
        assert.match(u, /mixsongid=204522080/);
        if (u.includes('pagesize=1&')) previews++;
        body = { status: 1, count, list: [] };
      }
      if (u.includes('getcommentsnum')) legacy++;
      return { status: 200, text: async () => JSON.stringify(body) };
    };
    const mod = await import('../index.js?nativeStats=' + Date.now());
    for (count of [0, 2, 6]) assert.equal((await mod.trackStats({ id })).comments, count);
    assert.equal(previews, 3);
    assert.equal(legacy, 0);
    count = null;
    assert.equal((await mod.comments({ id, sort: 'new' })).total, undefined);
    assert.equal((await mod.trackStats({ id })).comments, undefined);
    assert.equal(legacy, 1);
    globalThis.fetch = async () => ({ status: 200, text: async () => '{"status":0,"count":0}' });
    await assert.rejects(mod.comments({ id, sort: 'new' }));
  } finally { globalThis.fetch = original; }
});

test('concurrent previews share one request and later hot pages do not repeat it', async () => {
  setupHost();
  const original = globalThis.fetch;
  const id = '5e24d6f39954760386d3e0331c3c235a|0|204522080|43';
  let previews = 0;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes('getCommentWithLike')) previews++;
      const body = u.includes('topliked')
        ? { count: 40, list: [{ id: '1', content: 'hot' }] }
        : { count: 365, list: [] };
      return { status: 200, text: async () => JSON.stringify(body) };
    };
    const mod = await import('../index.js?parallelStats=' + Date.now());
    const stats = await Promise.all([mod.trackStats({ id }), mod.trackStats({ id })]);
    assert.deepEqual(stats.map(s => s.comments), [365, 365]);
    assert.equal(previews, 1);
    const first = await mod.comments({ id, sort: 'hot' });
    assert.equal(first.total, 365);
    assert.equal(first.cursor, 'p2');
    const next = await mod.comments({ id, sort: 'hot', cursor: first.cursor, offset: 1 });
    assert.equal(next.total, undefined);
    assert.equal(previews, 2);
  } finally { globalThis.fetch = original; }
});

test('Kugou comment contexts isolate tracks, albums, previews and floor replies', async () => {
  setupHost();
  const original = globalThis.fetch;
  const id = '0415b4592ec18157c0819dd5bd7c23c1|98180286|647807340|117';
  const foreign = { id: 'bad', content: 'other resource', special_child_id: '77' };
  let child = '301516482';
  try {
    globalThis.fetch = async () => ({
      status: 200,
      text: async () => JSON.stringify({
        status: 1, childrenid: child, count: 2, maxPage: 1,
        list: [foreign, { id: 'ok', content: 'same thread', special_child_id: child,
          replys: [foreign, { id: 'reply', content: 'implicit context' }] }],
      }),
    });
    const mod = await import('../index.js?contexts=' + Date.now());
    for (const sort of ['hot', 'new']) {
      const page = await mod.comments({ id, sort });
      assert.deepEqual(page.comments.map(c => c.id), ['ok']);
      assert.equal(page.comments[0].context, child);
      assert.deepEqual(page.comments[0].replies.map(c => c.id), ['reply']);
    }
    const floor = await mod.commentReplies({ id, commentId: 'ok', context: child });
    assert.deepEqual(floor.comments.map(c => c.id), ['ok']);
    child = '98180286';
    const album = await mod.albumComments({ id: child, sort: 'new' });
    assert.deepEqual(album.comments.map(c => c.id), ['ok']);
    await assert.rejects(mod.albumComments({ id: '88', sort: 'new' }));
  } finally {
    globalThis.fetch = original;
  }
});

test('Kugou uses the native page limit even when the total includes floor replies', async () => {
  setupHost();
  const original = globalThis.fetch;
  const id = '0415b4592ec18157c0819dd5bd7c23c1|98180286|647807340|117';
  try {
    globalThis.fetch = async url => ({
      status: 200,
      text: async () => JSON.stringify({
        status: 1, count: 19, combine_count: 27, maxPage: 1,
        list: String(url).includes('topliked') ? [] : Array.from({ length: 19 }, (_, i) => ({ id: String(i + 1), content: 'ok' })),
      }),
    });
    const mod = await import('../index.js?maxPage=' + Date.now());
    for (const sort of ['new', 'hot']) {
      const page = await mod.comments({ id, sort });
      assert.equal(page.comments.length, 19);
      assert.equal(page.total, 27);
      assert.equal(page.more, false);
      assert.equal(page.cursor, '');
    }
  } finally {
    globalThis.fetch = original;
  }
});

test('a failed Kugou floor request cannot masquerade as zero replies', async () => {
  setupHost();
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async () => ({
      status: 200, text: async () => JSON.stringify({ status: 0, err_code: 20028 }),
    });
    const mod = await import('../index.js?floorError=' + Date.now());
    await assert.rejects(mod.albumCommentReplies({ id: '42', commentId: '7' }), { code: 'failed' });
  } finally {
    globalThis.fetch = original;
  }
});

test('legacy Kugou replies resolve the thread, and hot cannot append another thread', async () => {
  setupHost();
  const original = globalThis.fetch;
  const id = '0415b4592ec18157c0819dd5bd7c23c1|98180286|647807340|117';
  const requests = [];
  try {
    globalThis.fetch = async raw => {
      const url = new URL(raw);
      requests.push(url);
      const hot = url.pathname.includes('topliked');
      return {
        status: 200,
        text: async () => JSON.stringify({
          status: 1, count: 1, childrenid: hot ? 77 : 301516482,
          list: [{ id: hot ? '1' : '2', content: 'test' }],
        }),
      };
    };
    const mod = await import('../index.js?legacyThread=' + Date.now());
    const result = await mod.commentReplies({ id, commentId: '33' });
    assert.equal(requests.at(-1).searchParams.get('childrenid'), '301516482');
    assert.equal(requests.at(-1).searchParams.get('mixsongid'), '647807340');
    assert.equal(result.comments[0].context, '301516482');
    const hot = await mod.comments({ id, sort: 'hot' });
    assert.deepEqual(hot.comments.map(c => c.id), ['1']);
    assert.equal(hot.more, false);
  } finally {
    globalThis.fetch = original;
  }
});
