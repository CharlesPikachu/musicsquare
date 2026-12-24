const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
const init = "document.addEventListener('DOMContentLoaded',init);";
assert.ok(script && script.includes(init), 'Expected the app initialization hook');

function createApp() {
  const requests = [];
  const toasts = [];
  const element = () => ({ style: {}, appendChild() {} });
  const audio = {
    src: '',
    paused: true,
    pause() { this.paused = true; },
    removeAttribute(name) { if (name === 'src') this.src = ''; },
    load() {},
    async play() { this.paused = false; }
  };
  const dom = Object.fromEntries([
    'searchStatus', 'searchCount', 'trackTitle', 'trackArtist', 'trackSourcePill',
    'trackQualityPill', 'coverImg', 'coverPlaceholder', 'playerStatus', 'playBtn'
  ].map(name => [name, element()]));
  dom.audio = audio;

  // Run the actual inline application without starting the browser UI. Replace
  // only rendering hooks and expose its internal functions to the test harness.
  const hooks = `
    renderMiniSearchList = () => {};
    renderPlaylistList = () => {};
    renderLyrics = () => {};
    updateMainFavButton = () => {};
    showToast = message => toasts.push(message);
    Object.assign(dom, testDom);
    globalThis.app = {state, dom, searchAllSources, requestMoreResults, playTrack, togglePlayPause};
  `;
  const context = {
    AbortController, URL, setTimeout, clearTimeout,
    document: { createElement: element },
    window: { location: { href: 'https://example.invalid/' } },
    console: { error() {}, warn() {} },
    testDom: dom, toasts,
    fetch(url, options) {
      // Deliberately allow aborted requests to resolve to exercise the guards.
      return new Promise((resolve, reject) => {
        requests.push({ url, signal: options?.signal, resolve, reject });
      });
    }
  };
  vm.runInNewContext(script.replace(init, hooks), context, { filename: 'index.html' });
  return { ...context.app, requests, toasts, audio };
}

function respond(request, body) {
  request.resolve({ json: async () => body });
}

function searchResponse(url, keyword) {
  const id = `${keyword}-id`;
  if (url.includes('qijieya')) return [{ name: keyword, url: `https://example.invalid/?id=${id}` }];
  if (url.includes('tang.api')) return [{ song_mid: id, song_title: keyword }];
  if (url.includes('oiapi')) return { data: [{ rid: id, song: keyword }] };
  if (url.includes('apicx')) return { code: 200, data: { songs: [{ songmid: id, '歌曲名称': keyword }] } };
  throw new Error(`Unexpected request: ${url}`);
}

function startSearch(app, keyword) {
  app.state.searchKeyword = keyword;
  return app.searchAllSources(true);
}

for (const oldFirst of [false, true]) {
  test(`superseded searches cannot update results or status (${oldFirst ? 'old' : 'new'} first)`, async () => {
    const app = createApp();
    app.state.enabledSources.joox = true;
    app.state.currentTrack = { uid: 'already-playing' };
    const old = startSearch(app, 'old');
    const oldRequests = app.requests.slice();
    const latest = startSearch(app, 'new');
    const newRequests = app.requests.slice(oldRequests.length);
    assert.equal(oldRequests.length, 4);
    assert.equal(newRequests.length, 4);
    assert.ok(oldRequests.every(request => request.signal.aborted));
    assert.ok(newRequests.every(request => !request.signal.aborted));

    const finish = (requests, keyword) => requests.forEach(request => respond(request, searchResponse(request.url, keyword)));
    if (oldFirst) {
      finish(oldRequests, 'old');
      await old;
      assert.equal(app.state.searchInProgress, true);
      assert.equal(app.state.searchResults.length, 0);
      finish(newRequests, 'new');
      await latest;
    } else {
      finish(newRequests, 'new');
      await latest;
      finish(oldRequests, 'old');
      await old;
    }
    assert.equal(app.state.searchInProgress, false);
    assert.equal(app.state.searchResults.length, 4);
    assert.ok(Array.from(app.state.searchResults).every(track => track.keyword === 'new'));
    assert.equal(app.state.trackMap.size, 4);
  });
}

test('loading more during a search does not start another request or advance pages', async () => {
  const app = createApp();
  app.state.currentTrack = { uid: 'already-playing' };
  const search = startSearch(app, 'query');
  const page = app.state.perSourcePage.netease;
  app.requestMoreResults();
  assert.equal(app.state.perSourcePage.netease, page);
  assert.equal(app.requests.length, 3);
  app.requests.forEach(request => respond(request, []));
  await search;
});

function qqTrack(id) {
  return { uid: `qq-${id}`, source: 'qq', qqId: id, title: id, artist: '', detailsLoaded: false };
}

function qqDetail(id, title) {
  return { song_mid: id, song_title: title, song_play_url: `mock:${title}` };
}

test('a late detail response cannot replace the selected track', async () => {
  const app = createApp();
  const first = qqTrack('a');
  const second = qqTrack('b');
  const old = app.playTrack(first);
  const latest = app.playTrack(second);
  assert.equal(app.requests[0].signal.aborted, true);
  respond(app.requests[1], qqDetail('b', 'B'));
  await latest;
  respond(app.requests[0], qqDetail('a', 'A'));
  await old;
  assert.equal(app.state.currentTrack, second);
  assert.equal(app.dom.trackTitle.textContent, 'B');
  assert.equal(app.audio.src, 'mock:B');
  assert.equal(first.title, 'a');
  assert.equal(app.state.isPlaying, true);
  assert.equal(app.state.isLoadingTrack, false);
  assert.equal(app.toasts.length, 0);
});

test('reselecting the same track cannot overwrite its newer details', async () => {
  const app = createApp();
  const track = qqTrack('a');
  const old = app.playTrack(track);
  const latest = app.playTrack(track);
  respond(app.requests[1], qqDetail('a', 'new'));
  await latest;
  respond(app.requests[0], qqDetail('a', 'old'));
  await old;
  assert.equal(track.title, 'new');
  assert.equal(track.audioUrl, 'mock:new');
  assert.equal(app.audio.src, 'mock:new');
});

test('a rejected play promise from a superseded track does not show an error', async () => {
  const app = createApp();
  let rejectOldPlay;
  let calls = 0;
  app.audio.play = function () {
    this.paused = false;
    return ++calls === 1 ? new Promise((resolve, reject) => { rejectOldPlay = reject; }) : Promise.resolve();
  };
  const ready = id => ({ ...qqTrack(id), detailsLoaded: true, audioUrl: `mock:${id}` });
  const old = app.playTrack(ready('a'));
  await new Promise(resolve => setImmediate(resolve));
  const latest = app.playTrack(ready('b'));
  await latest;
  rejectOldPlay(new Error('Interrupted'));
  await old;
  assert.equal(app.audio.src, 'mock:b');
  assert.equal(app.state.isPlaying, true);
  assert.equal(app.toasts.length, 0);
});

test('a failed selection cannot resume the previous audio', async () => {
  const app = createApp();
  await app.playTrack({ ...qqTrack('a'), detailsLoaded: true, audioUrl: 'mock:a' });
  assert.equal(app.audio.src, 'mock:a');
  const selection = app.playTrack({ uid: 'kuwo-b', source: 'kuwo', keyword: 'b' });
  app.requests[0].reject(new Error('Network unavailable'));
  await selection;
  app.togglePlayPause();
  assert.equal(app.audio.src, '');
  assert.equal(app.audio.paused, true);
  assert.equal(app.state.isLoadingTrack, false);
  assert.equal(app.toasts.length, 1);
});
