// Exercise the bundled page without a browser, DNS, STUN or real network interfaces.
const fs = require('fs');
const vm = require('vm');
const assert = require('assert').strict;
const source = fs.readFileSync(process.argv[2], 'utf8').split('<script>')[1].split('</script>')[0];

async function simulate(candidates, expected, mode) {
  let timeout, connection, retry, closed = 0;
  const elements = {title: {}, detail: {}, again: {addEventListener: (_, fn) => { retry = fn; }}};
  class Peer {
    constructor(config) {
      assert.equal(JSON.stringify(config), '{"iceServers":[]}');
      connection = this;
    }
    createDataChannel() {}
    async createOffer() {
      if (mode === 'error') throw new Error('unavailable');
      return {};
    }
    async setLocalDescription() {
      for (const address of candidates) this.onicecandidate({candidate: {type: 'host', address}});
      if (mode !== 'timeout') this.onicecandidate({candidate: null});
    }
    close() { closed++; }
  }
  vm.runInNewContext(source, {
    document: {getElementById: key => elements[key]},
    RTCPeerConnection: mode === 'disabled' ? undefined : Peer,
    setTimeout: (fn, delay) => { assert.equal(delay, 5000); timeout = fn; },
    clearTimeout: () => { timeout = null; }
  }, {timeout: 1000});
  for (let round = 1; round <= 2; round++) {
    await new Promise(resolve => setImmediate(resolve));
    if (mode === 'timeout') timeout();
    if (connection) connection.onicecandidate({candidate: {type: 'host', address: '10.0.0.1'}});
    assert.equal(elements.title.textContent, expected);
    assert.equal(elements.again.disabled, false);
    assert.equal(timeout, null);
    assert.equal(closed, mode === 'disabled' ? 0 : round);
    for (const address of candidates) {
      if (address) assert(!JSON.stringify(elements).includes(address));
    }
    if (round === 1) await retry();
  }
}

(async () => {
  await simulate(['masked.local'], '本次只看到临时主机名');
  await simulate(['masked.local', '192.168.10.20'], '网页可见本机 IP');
  await simulate(['2001:db8::1234'], '网页可见本机 IP');
  await simulate(['masked.local', null], '暂时无法判断');
  for (const mode of ['empty', 'timeout', 'disabled', 'error']) {
    await simulate([], '暂时无法判断', mode);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
