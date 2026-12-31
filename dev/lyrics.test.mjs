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

const encode = text => Buffer.from(text).toString('base64');
const song = '[00:01.00]テスト一\n[00:02.00]\n[00:03.00]テスト二';
const language = rows => '[language:' + encode(JSON.stringify({
  content: [
    { type: 0, lyricContent: [['test one'], [''], ['test two']] },
    { type: 1, lyricContent: rows },
  ],
})) + ']\n';

function fixture(t, downloads, candidates = [{ id: 'a' }]) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async raw => {
    const url = new URL(raw);
    const id = url.searchParams.get('id');
    const result = url.pathname === '/search' ? { candidates } : downloads[id];
    if (id) calls.push(id);
    return { status: 200, text: async () => JSON.stringify(result) };
  });
  return calls;
}

test('language metadata preserves pauses and ignores phonetics', async t => {
  fixture(t, { a: { content: encode(language([['测试一'], [''], ['测试二']]) + song) } });
  const { lines } = await mod.lyrics({ id: 'aa' });
  assert.deepEqual(lines.map(l => l.translation || ''), ['测试一', '', '测试二']);
  assert.deepEqual(lines.map(l => l.start), [1000, 2000, 3000]);
});

test('invalid or truncated metadata never shifts a translation', async t => {
  for (const label of ['[language:!!!!]\n', language([['错行']]), language([['甲'], ['乙'], ['丙']])]) {
    fixture(t, { a: { content: encode(label + song) } });
    const { lines } = await mod.lyrics({ id: 'aa' });
    assert.deepEqual(lines.map(l => l.text), ['テスト一', '', 'テスト二']);
    assert.ok(lines.every(l => !l.translation));
    t.mock.restoreAll();
  }
});

test('paired Chinese lines retain timing without merging duets or phonetics', async t => {
  const content = encode([
    '[00:01]テスト一', '[00:01]测试一', '[00:03]テスト二', '[00:03]测试二',
    '[00:05]声あ', '[00:05]声い', '[00:07]声う', '[00:07]koe',
  ].join('\n'));
  fixture(t, { a: { content } });
  const { lines } = await mod.lyrics({ id: 'aa' });
  assert.equal(lines[0].translation, '测试一');
  assert.equal(lines[0].end, 3000);
  assert.deepEqual(lines.slice(2).map(l => l.text), ['声あ', '声い', '声う', 'koe']);
});

test('translated candidates require the same recording and fall back on failure', async t => {
  const candidates = [
    { id: 'a' }, { id: 'wrong', hash: 'bb', has_translate: 1 }, { id: 'b', hash: 'AA', has_translate: 1 },
  ];
  const calls = fixture(t, { a: { content: encode(song) }, b: { content: '!' } }, candidates);
  assert.equal((await mod.lyrics({ id: 'aa' })).lines[0].text, 'テスト一');
  assert.deepEqual(calls, ['b', 'a']);
});

test('a separate timed translation only fills exact timestamps', async t => {
  fixture(t, { a: { content: encode(song), translation: '[00:01]测试一\n[00:04]测试二' } });
  const { lines } = await mod.lyrics({ id: 'aa' });
  assert.equal(lines[0].translation, '测试一');
  assert.ok(!lines[2].translation);
});

test('an explicitly different hash is never a lyric fallback', async t => {
  const calls = fixture(t, { wrong: { content: encode(song) } }, [{ id: 'wrong', hash: 'bb' }]);
  assert.deepEqual((await mod.lyrics({ id: 'aa' })).lines, []);
  assert.deepEqual(calls, []);
});

test('a translated copy of the same recording wins without downloading both', async t => {
  const candidates = [{ id: 'a' }, { id: 'b', hash: 'AA', has_translate: true }];
  const calls = fixture(t, { b: { content: encode(song), translation: '[00:01]测试一' } }, candidates);
  const result = await mod.lyrics({ id: 'aa' });
  assert.equal(result.lines[0].translation, '测试一');
  assert.deepEqual(calls, ['b']);
});

test('repeated timestamps expand in order and ambiguous translations stay empty', async t => {
  fixture(t, { a: {
    content: encode('[00:03][00:01]テスト一'),
    translation: '[00:01]测试一\n[00:03]第二次\n[00:03]冲突',
  } });
  const { lines } = await mod.lyrics({ id: 'aa' });
  assert.deepEqual(lines.map(l => [l.start, l.translation || '']), [[1000, '测试一'], [3000, '']]);
});
