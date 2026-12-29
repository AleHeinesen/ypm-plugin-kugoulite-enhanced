import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

globalThis.host = {
  setting: () => '', language: () => 'zh-CN',
  storage: { get: () => null, set() {}, remove() {} },
  crypto: { md5: (s) => crypto.createHash('md5').update(String(s)).digest('hex') },
  log() {},
};
// Keep the plugin's background check-in timers out of these offline tests.
const timers = { setTimeout, setInterval };
globalThis.setTimeout = globalThis.setInterval = () => 0;
const mod = await import('../index.js');
Object.assign(globalThis, timers);

function catalog(t, responses) {
  t.mock.method(globalThis, 'fetch', async (url) => {
    const path = new URL(url).pathname;
    assert.ok(Object.hasOwn(responses, path), 'missing fixture ' + path);
    return { status: 200, text: async () => JSON.stringify({ status: 1, data: responses[path] }) };
  });
}

test('album and nested track credits survive empty authors without truncating titles', async (t) => {
  const title = '【手风琴】Octopath Traveler - Primrose, the Dancer';
  catalog(t, {
    '/kmr/v2/albums': [{ album_id: 12, authors: [], author_name: '风流先森' }],
    '/v1/album_audio/lite': { songs: [
      { authors: [], base: { audio_name: title, author_name: '风流先森' }, audio_info: { hash: 'aa' } },
      { authors: [], base: { audio_name: 'Part A - Part B' }, audio_info: { hash: 'bb' } },
      { authors: [{ author_id: 22, author_name: 'Duet' }], base: { audio_name: 'Song', author_name: 'Other' }, hash: 'cc' },
    ] },
  });
  const { album, tracks } = await mod.album({ id: '12' });
  assert.equal(album.artists[0]?.id, '风流先森');
  assert.equal(tracks[0].name, title);
  assert.equal(tracks[0].artists[0].id, album.artists[0].id);
  assert.equal(tracks[1].name, 'Part A - Part B');
  assert.deepEqual(tracks[1].artists, []);
  assert.equal(tracks[2].artists[0].id, '22');
});

test('legacy playlist names give each performer a navigable artist reference', async (t) => {
  catalog(t, {
    '/v2/search/song': { lists: [{ name: '风流先森、Echo - A - B', hash: 'aa' }, { SongName: 'A - B', hash: 'bb' }] },
    '/v1/search/author': { lists: [{ AuthorName: 'Other', AuthorId: 1 }, { AuthorName: '风流先森', AuthorId: 290056 }] },
    '/kmr/v3/author': { author_name: '风流先森' },
    '/kmr/v1/audio_group/author': [],
    '/kmr/v1/author/albums': [],
  });
  const { tracks } = await mod.search({ query: 'A', kind: 'tracks', matching: true });
  assert.deepEqual(tracks[0].artists.map(a => a.id), ['风流先森', 'Echo']);
  assert.equal(tracks[0].name, 'A - B');
  assert.equal(tracks[1].name, 'A - B');
  assert.equal((await mod.artist({ id: tracks[0].artists[0].id })).artist.id, '290056');
});

test('name lookup cannot open the first unrelated or ambiguous artist', async (t) => {
  const lists = [{ AuthorName: 'Other', AuthorId: 42 }];
  catalog(t, { '/v1/search/author': { lists }, '/kmr/v1/audio_group/author': [] });
  await assert.rejects(mod.artistSongs({ id: 'Echo' }), { code: 'unavailable' });
  lists.push({ AuthorName: 'Echo', AuthorId: 2 }, { AuthorName: 'Echo', AuthorId: 3 });
  await assert.rejects(mod.artistSongs({ id: 'Echo' }), { code: 'unavailable' });
});

test('artist page survives a missing track listing and only shows public results with the correct ID', async (t) => {
  t.mock.method(globalThis, 'fetch', async (url) => {
    const path = new URL(url).pathname;
    if (path === '/kmr/v1/audio_group/author') throw new Error('offline');
    const data = {
      '/kmr/v3/author': { author_name: 'Echo' },
      '/kmr/v1/author/albums': [{ album_id: 25, album_name: 'Stars' }],
      '/v2/search/song': { lists: [
        { SongName: 'Wrong Echo', Singers: [{ name: 'Echo', id: 999 }], hash: 'aa' },
        { SongName: 'Right Echo', Singers: [{ name: 'Echo', id: 23 }], hash: 'bb' },
      ] },
    }[path];
    return { status: 200, text: async () => JSON.stringify({ status: 1, data }) };
  });
  const page = await mod.artist({ id: '23' });
  assert.equal(page.albums[0].id, '25');
  assert.deepEqual(page.tracks.map(a => a.name), ['Right Echo']);
});

test('numeric performer names are looked up by name, catalog IDs remain numeric', async (t) => {
  catalog(t, {
    '/v2/search/song': { lists: [{ name: '123 - A', hash: 'aa' }] },
    '/v1/search/author': { lists: [{ AuthorName: '123', AuthorId: 77 }] },
    '/kmr/v3/author': { author_name: '123' },
    '/kmr/v1/audio_group/author': [],
    '/kmr/v1/author/albums': [],
  });
  const { tracks } = await mod.search({ query: 'A', kind: 'tracks', matching: true });
  const { artist } = await mod.artist({ id: tracks[0].artists[0].id });
  assert.equal(artist.id, '77');
});
