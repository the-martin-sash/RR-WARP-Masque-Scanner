// Loads the package's LuCI files the way LuCI does, on stubs, and checks what a
// syntax check cannot: that protocol/masque.js registers "masque" with a working
// form, so Network -> Interfaces does not say "Unsupported protocol type".
//
//   node tools/ci/luci-test.js
'use strict';
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const res = path.join(__dirname, '../../luci-app-warp-masque/htdocs/luci-static/resources');

function load(file, deps) {
	const src = fs.readFileSync(path.join(res, file), 'utf8').replace(/^'require ([^']*)';$/mg, '');
	return new Function(...Object.keys(deps), src)(...Object.values(deps));
}

const conf = { endpoint: '162.159.198.1:443,162.159.199.2:500' };
const uci = {
	get: (c, s, o) => conf[o],
	set: (c, s, o, v) => { conf[o] = v; }
};
let registered = null;
const network = {
	getIfnameOf: (x) => x,
	registerProtocol: (name, methods) => { registered = { name, methods }; return methods; }
};
const form = { Value: 'Value', Flag: 'Flag', ListValue: 'ListValue', DynamicList: 'DynamicList', DummyValue: 'DummyValue' };
load('protocol/masque.js', { uci, network, form, L: { toArray: (v) => Array.isArray(v) ? v : [ v ] } });

assert.strictEqual(registered.name, 'masque');
const p = Object.assign({ sid: 'masque', _ubus: () => null }, registered.methods);
assert.strictEqual(p.getI18n(), 'WARP MASQUE');
assert.strictEqual(p.getIfname(), 'masque');
assert.ok(p.isVirtual() && p.isFloating() && p.containsDevice('masque'));

const opts = {};
const s = { taboption(tab, cls, name) { return opts[name] = { tab, cls, name, value() {}, depends(o, v) { this.dep = [ o, v ]; } }; } };
p.renderFormOptions(s);
assert.deepStrictEqual(Object.keys(opts), [ 'endpoint', 'transport', '_h2note', 'sni', 'ipv6', 'pq', 'mtu' ]);
assert.deepStrictEqual(opts._h2note.dep, [ 'transport', 'h2' ]);
assert.deepStrictEqual(opts.endpoint.cfgvalue('masque'), [ '162.159.198.1:443', '162.159.199.2:500' ]);
opts.endpoint.write('masque', [ '162.159.199.1:443', '[2606:4700:103::1]:443' ]);
assert.strictEqual(conf.endpoint, '162.159.199.1:443,[2606:4700:103::1]:443');
for (const ok of [ '', '1.2.3.4:443', '[2606:4700:103::1]:8095' ])
	assert.strictEqual(opts.endpoint.validate('masque', ok), true, ok);
for (const bad of [ '1.2.3.4', '1.2.3.400:443', 'example.com:443', '1.2.3.4:0', '1.2.3.4:99999', '2606::1:443' ])
	assert.notStrictEqual(opts.endpoint.validate('masque', bad), true, bad);

// LuCI adds this one itself after renderFormOptions().
const dr = s.taboption('advanced', form.Flag, 'defaultroute');
assert.strictEqual(dr.cfgvalue('masque'), '0', 'no default route unless asked for');
assert.strictEqual(dr.rmempty, false);
conf.defaultroute = '1';
assert.strictEqual(dr.cfgvalue('masque'), '1');

console.log('luci-test: ok');
