// Browser and HTTP/ICE are simulated. Any unexpected destination is a test failure.
const fs = require('fs');
const vm = require('vm');
const assert = require('assert').strict;
const source = fs.readFileSync(process.argv[2], 'utf8').split('<script>')[1].split('</script>')[0];

async function scenario(mode) {
  const elements = {status:{}, heading:{}, detail:{}};
  const timers = new Map(), requests = [], options = [];
  let closed = 0, returned = null, peer, aborted = false;
  class Peer {
    constructor(opts) { options.push(JSON.parse(JSON.stringify(opts))); peer = this; }
    createDataChannel() {}
    async createOffer() {
      if (mode === 'error') throw Error('disabled');
      return {};
    }
    async setLocalDescription() {
      this.onicecandidate({candidate:{type:'host', address:'hidden.local'}});
      this.onicecandidate({candidate:{type:'host', address:'192.168.5.1'}});
      this.onicecandidate({candidate:{candidate:'candidate:2 1 UDP 12 1.1.1.1 45300 typ srflx raddr 0.0.0.0'}});
      this.onicecandidate({candidate:{type:'relay', address:'1.2.3.4'}});
      this.onicecandidate({candidate:{type:'srflx', address:'1.1.1.1'}});
      if (mode !== 'timeout') this.onicecandidate({candidate:null});
    }
    close() { closed++; }
  }
  class Controller {
    constructor() { this.signal = {}; }
    abort() { aborted = true; if (this.signal.abort) this.signal.abort(); }
  }
  async function fetch(url, init) {
    requests.push([url, init]);
    if (url === '/ticket') {
      returned = JSON.parse(init.body);
      return {status:mode === 'closed' ? 403 : 204};
    }
    if (mode === 'offline') throw Error('offline');
    if (mode === 'blocked' && url.includes('api6.')) {
      return new Promise((_, reject) => { init.signal.abort = () => reject(Error('aborted')); });
    }
    return {ok:true, text:async () => url.includes('api6.') ? '2606:4700:4700::1111\n' : '8.8.8.8'};
  }
  vm.runInNewContext(source, {
    document:{getElementById:key => elements[key]}, location:{pathname:'/ticket'}, fetch,
    AbortController:Controller, RTCPeerConnection:mode === 'disabled' ? undefined : Peer,
    setTimeout:(fn, ms) => {timers.set(ms, fn);return ms;}, clearTimeout:ms => timers.delete(ms)
  }, {timeout:1000});
  await new Promise(resolve => setImmediate(resolve));
  if (mode === 'timeout') timers.get(4500)();
  if (mode === 'blocked') timers.get(4000)();
  await new Promise(resolve => setImmediate(resolve));
  if (peer) peer.onicecandidate({candidate:{type:'host', address:'3.3.3.3'}});
  assert.deepEqual(requests.map(([url]) => url), ['https://api.ipify.org/', 'https://api6.ipify.org/', '/ticket']);
  requests.forEach(([,init],i) => {
    assert.equal(init.credentials, 'omit');
    assert.equal(init.redirect, 'error');
    if (i < 2) {
      assert.equal(init.referrerPolicy, 'no-referrer');
      assert.equal(init.body, undefined);
    } else {
      assert.equal(init.mode, 'same-origin');
      assert.equal(init.method, 'POST');
      assert.equal(init.headers['Content-Type'], 'application/json');
    }
  });
  assert.equal(timers.size, 0);
  assert.equal(closed, mode === 'disabled' ? 0 : 1);
  if (peer) assert.deepEqual(options, [{iceServers:[{urls:'stun:stun.cloudflare.com:3478'}]}]);
  assert.equal(aborted, mode === 'blocked');
  assert.equal(returned.state, ({timeout:'timeout', disabled:'unsupported', error:'error'})[mode] || 'complete');
  assert.equal(returned.v4, mode === 'offline' ? '' : '8.8.8.8');
  assert.equal(returned.v6, ['offline','blocked'].includes(mode) ? '' : '2606:4700:4700::1111');
  if (!['error','disabled'].includes(mode)) {
    assert.deepEqual(returned.host, ['192.168.5.1']);
    assert.deepEqual(returned.srflx, ['1.1.1.1']);
    assert(returned.masked);
  }
  assert.equal(elements.status.textContent, mode === 'closed' ? '未能返回结果' : '已返回 PureIP');
  for (const ip of ['8.8.8.8','192.168.5.1','1.1.1.1','2606:']) assert(!JSON.stringify(elements).includes(ip));
}

(async () => {
  for (const mode of ['ok','offline','disabled','timeout','blocked','error','closed']) await scenario(mode);
})().catch(error => { console.error(error); process.exitCode = 1; });
