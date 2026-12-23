'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

// luci-app-warp-masque: WARP account with a MASQUE device, MASQUE endpoint
// scan and the "masque" router interface. Installs next to RR WARP Scanner
// and touches none of its files.

var OBJ = 'luci.warpmasque';
var IFACE = 'masque';

var callAccount   = rpc.declare({ object: OBJ, method: 'accountStatus' });
var callRegister  = rpc.declare({ object: OBJ, method: 'register' });
var callRenew     = rpc.declare({ object: OBJ, method: 'renewAccount' });
var callDelete    = rpc.declare({ object: OBJ, method: 'deleteAccount' });
var callRegLog    = rpc.declare({ object: OBJ, method: 'registerLog' });
var callConfBase  = rpc.declare({ object: OBJ, method: 'confBase' });
var callVersion   = rpc.declare({ object: OBJ, method: 'version' });
var callSettings  = rpc.declare({ object: OBJ, method: 'getSettings' });
var callSave      = rpc.declare({ object: OBJ, method: 'saveOpts',
	params: [ 'proto', 'sni', 'pq', 'ipv6', 'ipv6_pool', 'timeout', 'jobs', 'sample', 'port', 'tg', 'tun_ping', 'yt', 'sites' ] });
var callScanStart = rpc.declare({ object: OBJ, method: 'scanStart' });
var callScanStop  = rpc.declare({ object: OBJ, method: 'scanStop' });
var callScanStat  = rpc.declare({ object: OBJ, method: 'scanStatus' });
var callResult    = rpc.declare({ object: OBJ, method: 'scanResult' });
var callClear     = rpc.declare({ object: OBJ, method: 'scanResultClear' });
var callLog       = rpc.declare({ object: OBJ, method: 'scanLog' });
var callApply     = rpc.declare({ object: OBJ, method: 'ifaceApply',
	params: [ 'endpoint', 'transport', 'sni', 'pq', 'ipv6' ] });
var callIfStatus  = rpc.declare({ object: OBJ, method: 'ifaceStatus' });
var callIfDown    = rpc.declare({ object: OBJ, method: 'ifaceDown' });

function badge(text, color) {
	return E('span', { style: 'background:' + color + ';color:#fff;padding:2px 8px;border-radius:3px;font-weight:600' }, text);
}

function hint(text) {
	return E('div', { style: 'color:#888;font-size:11px;margin-top:2px' }, text);
}

function field(label, node, help) {
	var row = E('div', { 'class': 'cbi-value' });
	row.appendChild(E('label', { 'class': 'cbi-value-title' }, label));
	var f = E('div', { 'class': 'cbi-value-field' });
	f.appendChild(node);
	if (help) f.appendChild(hint(help));
	row.appendChild(f);
	return row;
}

function checkbox(name, on, text) {
	var c = E('input', { type: 'checkbox', name: name });
	c.checked = !!on;
	var l = E('label', {});
	l.appendChild(c);
	l.appendChild(document.createTextNode(' ' + text));
	return { box: c, label: l };
}

function copyText(txt, btn) {
	var done = function() {
		var old = btn.textContent;
		btn.textContent = 'Скопировано';
		window.setTimeout(function() { btn.textContent = old; }, 1500);
	};
	if (navigator.clipboard && window.isSecureContext) {
		navigator.clipboard.writeText(txt).then(done);
		return;
	}
	var ta = E('textarea', { style: 'position:fixed;opacity:0' }, txt);
	document.body.appendChild(ta);
	ta.select();
	try { document.execCommand('copy'); done(); } catch (e) {}
	document.body.removeChild(ta);
}

// usque config.json for one endpoint - what the engine's renderMasqueConf
// writes, so "usque socks -c config.json" runs it as is.
function usqueConf(base, endpoint, h2) {
	var host = String(endpoint).replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
	var v6 = host.indexOf(':') >= 0;
	var c = {
		private_key: base.private_key || '',
		endpoint_v4: '162.159.198.2',
		endpoint_v6: '2606:4700:104::2',
		endpoint_pub_key: base.endpoint_pub_key || '',
		id: base.id || '',
		access_token: base.access_token || '',
		ipv4: base.ipv4 || '',
		ipv6: base.ipv6 || ''
	};
	if (h2) { if (v6) c.endpoint_h2_v6 = host; else c.endpoint_h2_v4 = host; }
	else { if (v6) c.endpoint_v6 = host; else c.endpoint_v4 = host; }
	return JSON.stringify(c, null, 2);
}

function ms(v, good, ok) {
	if (!v) return E('span', { style: 'color:#888' }, '—');
	var col = v <= good ? '#16a34a' : (v <= ok ? '#ca8a04' : '#dc2626');
	return E('span', { style: 'color:' + col + ';font-weight:600' }, v + ' мс');
}

// "https://Пример.рф/page, a.com" -> ["xn--e1afmkfd.xn--p1ai", "a.com"]: people
// paste links, and the engine wants bare names.
function parseSites(text) {
	var out = [], bad = [];
	String(text || '').split(/[\s,;]+/).forEach(function(x) {
		if (!x) return;
		var host = '';
		try { host = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(x) ? x.replace(/^[a-z][a-z0-9+.-]*:/i, 'https:') : 'https://' + x).host; } catch (e) {}
		if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)+(:\d+)?$/.test(host)) bad.push(x);
		else if (out.indexOf(host) < 0) out.push(host);
	});
	return { list: out, bad: bad };
}

var FAILS = { dns: 'имя не найдено через туннель', connect: 'нет соединения', tls: 'неверный сертификат',
	http: 'соединение оборвано', timeout: 'нет ответа за отведённое время' };

// One site cell: the time when it opened, else the refusal code or "нет".
function siteCell(s) {
	if (!s) return '—';
	if (s.ok) return ms(s.rtt_ms || 1, 300, 800);
	return E('span', { style: 'color:#dc2626;font-weight:600',
		title: s.code ? 'Сайт ответил отказом (HTTP ' + s.code + '): возможно, он не пускает адреса WARP'
			: (FAILS[s.fail] || 'не открылся') }, s.code ? 'код ' + s.code : 'нет');
}

function youtubeCell(y) {
	if (!y) return '—';
	if (y.ok) return ms(y.rtt_ms || 1, 300, 800);
	var hosts = y.hosts || [];
	var up = hosts.filter(function(h) { return h.ok; }).length;
	return E('span', { style: 'color:' + (up ? '#ca8a04' : '#dc2626') + ';font-weight:600',
		title: hosts.map(function(h) {
			return h.host + ': ' + (h.ok ? 'открылся' : (h.code ? 'код ' + h.code : (FAILS[h.fail] || 'не открылся')));
		}).join('\n') }, up ? 'частично' : 'нет');
}

// The endpoint the user picked, then up to two spares from the same scan. Other
// addresses go first: another port of a dead address is rarely any better.
function withSpares(first, list) {
	var ip = function(ep) { return String(ep).replace(/:\d+$/, ''); };
	var out = [ first ], ips = [ ip(first) ];
	[ true, false ].forEach(function(newAddress) {
		list.forEach(function(r) {
			if (out.length >= 3 || r.torn || out.indexOf(r.endpoint) >= 0) return;
			if (newAddress && ips.indexOf(ip(r.endpoint)) >= 0) return;
			out.push(r.endpoint);
			ips.push(ip(r.endpoint));
		});
	});
	return out.join(',');
}

return view.extend({
	load: function() {
		return Promise.all([ callAccount(), callSettings(), callResult(), callConfBase(), callVersion() ]);
	},

	render: function(data) {
		this.acct = data[0] || {};
		this.settings = data[1] || {};
		this.confBase = data[3] || {};
		var ver = (data[4] && data[4].version) || '?';

		var root = E('div', { 'class': 'cbi-map' });
		root.appendChild(E('h2', {}, 'WARP MASQUE'));
		root.appendChild(E('div', { 'class': 'cbi-map-descr' },
			'Cloudflare WARP в режиме MASQUE (HTTP/3 или HTTP/2): аккаунт, поиск рабочих эндпоинтов и ' +
			'интерфейс «' + IFACE + '» на роутере. Версия ' + ver + '.'));

		root.appendChild(this.renderAccount());
		root.appendChild(this.renderIface());
		root.appendChild(this.renderScan());
		root.appendChild(this.renderLog());

		this.showResult(data[2] || {});
		this.refreshIface();
		var self = this;
		poll.add(function() { return self.refreshIface(); }, 5);
		callScanStat().then(function(st) { if (st && st.running) self.pollScan(); });
		if (this.acct.registering) this.pollRegister();
		return root;
	},

	// ------------------------------------------------------------- account --
	renderAccount: function() {
		var self = this;
		var sec = E('div', { 'class': 'cbi-section' });
		sec.appendChild(E('h3', {}, 'Аккаунт WARP'));
		this.acctBody = E('div', {});
		sec.appendChild(this.acctBody);
		this.regLog = E('pre', { style: 'display:none;max-height:180px;overflow:auto;font-size:11px;white-space:pre-wrap' });
		sec.appendChild(this.regLog);
		this.drawAccount();
		return sec;
	},

	drawAccount: function() {
		var self = this, a = this.acct || {};
		var body = this.acctBody;
		while (body.firstChild) body.removeChild(body.firstChild);
		var t = E('table', { 'class': 'table' });
		var row = function(k, v) {
			var tr = E('tr', { 'class': 'tr' });
			tr.appendChild(E('td', { 'class': 'td left', style: 'width:180px' }, k));
			var td = E('td', { 'class': 'td left' });
			td.appendChild(typeof v === 'string' ? document.createTextNode(v) : v);
			tr.appendChild(td);
			t.appendChild(tr);
		};
		row('Состояние', a.registering ? badge('РЕГИСТРАЦИЯ…', '#b45309')
			: (a.registered ? badge('ЗАРЕГИСТРИРОВАН', '#16a34a') : badge('НЕ ЗАРЕГИСТРИРОВАН', '#b91c1c')));
		if (a.registered) {
			row('Устройство MASQUE', E('code', {}, a.id || ''));
			row('Адрес', (a.ipv4 || '') + (a.ipv6 ? '  /  ' + a.ipv6 : ''));
		}
		body.appendChild(t);

		var btns = E('div', { style: 'margin-top:8px;display:flex;gap:8px;flex-wrap:wrap' });
		var reg = E('button', { 'class': 'btn cbi-button cbi-button-apply' },
			a.registered ? 'Перерегистрировать' : 'Зарегистрировать');
		reg.disabled = !!a.registering;
		reg.addEventListener('click', function() {
			if (a.registered && !window.confirm('Зарегистрировать новый аккаунт WARP вместо текущего?')) return;
			(a.registered ? callRenew() : callRegister()).then(function(r) {
				if (r && r.error) { ui.addNotification(null, E('p', {}, r.error), 'error'); return; }
				self.acct.registering = true;
				self.drawAccount();
				self.pollRegister();
			});
		});
		btns.appendChild(reg);
		if (a.registered) {
			var del = E('button', { 'class': 'btn cbi-button cbi-button-remove' }, 'Удалить аккаунт');
			del.addEventListener('click', function() {
				if (!window.confirm('Удалить аккаунт WARP с роутера?')) return;
				callDelete().then(function() { return self.reloadAccount(); });
			});
			btns.appendChild(del);
		}
		body.appendChild(btns);
		body.appendChild(hint('Регистрация идёт по той же схеме, что в RR WARP Scanner: напрямую, затем через ' +
			'ZeroBlock (если установлен), затем через opera-proxy. Аккаунт хранится отдельно, в /etc/warp-masque.json.'));
	},

	reloadAccount: function() {
		var self = this;
		return Promise.all([ callAccount(), callConfBase() ]).then(function(r) {
			self.acct = r[0] || {};
			self.confBase = r[1] || {};
			self.drawAccount();
		});
	},

	pollRegister: function() {
		var self = this;
		this.regLog.style.display = '';
		var tick = function() {
			return callRegLog().then(function(r) {
				self.regLog.textContent = (r && r.log) || '';
				self.regLog.scrollTop = self.regLog.scrollHeight;
				if (r && !r.running) {
					poll.remove(tick);
					self.reloadAccount().then(function() {
						if (!self.acct.registered)
							ui.addNotification(null, E('p', {}, 'Регистрация не удалась — подробности в журнале регистрации.'), 'error');
					});
				}
			});
		};
		poll.add(tick, 2);
	},

	// --------------------------------------------------------------- scan ---
	renderScan: function() {
		var self = this, s = this.settings;
		var sec = E('div', { 'class': 'cbi-section' });
		sec.appendChild(E('h3', {}, 'Поиск эндпоинтов MASQUE'));

		var proto = E('select', { name: 'proto', 'class': 'cbi-input-select' });
		[['masque', 'HTTP/3 (QUIC)'], ['masque-h2', 'HTTP/2 (TCP)']].forEach(function(o) {
			var opt = E('option', { value: o[0] }, o[1]);
			if ((s.proto || 'masque') === o[0]) opt.selected = true;
			proto.appendChild(opt);
		});
		sec.appendChild(field('Протокол', proto,
			'HTTP/3: адреса 162.159.198.1/.2 и 162.159.199.1/.2. HTTP/2: подсети 162.159.198.0/24 и 162.159.199.0/24. ' +
			'Порты 443, 500, 1701, 4500, 4443, 8443, 8095.'));

		var sni = E('input', { type: 'text', name: 'sni', 'class': 'cbi-input-text', value: s.sni || '',
			placeholder: 'consumer-masque.cloudflareclient.com' });
		sec.appendChild(field('SNI', sni, 'Пусто — стандартный. Другое имя иногда проходит DPI. Действует на скан и на интерфейс.'));

		var pq = checkbox('pq', s.pq, 'Пост-квантовый обмен ключами (X25519MLKEM768)');
		sec.appendChild(field('Обмен ключами', pq.label,
			'Выключено — P-256: первый пакет QUIC помещается в один пакет. В некоторых мобильных сетях ' +
			'пост-квантовое рукопожатие зависает; интерфейс тогда сам перейдёт на P-256.'));

		var v6pool = checkbox('ipv6_pool', s.ipv6_pool, 'Сканировать IPv6-адреса MASQUE');
		sec.appendChild(field('IPv6', v6pool.label, 'Нужен рабочий IPv6 у роутера.'));

		var num = function(name, val, min, max) {
			return E('input', { type: 'number', name: name, min: min, max: max, value: val, 'class': 'cbi-input-text', style: 'width:90px' });
		};
		var timeout = num('timeout', s.timeout || 5, 1, 30);
		var jobs = num('jobs', s.jobs || 8, 1, 64);
		var sample = num('sample', s.sample || 25, 1, 256);
		var port = num('port', s.port || 0, 0, 65535);
		sec.appendChild(field('Таймаут, с', timeout, 'Ожидание подключения к эндпоинту.'));
		sec.appendChild(field('Потоков', jobs, 'Сколько эндпоинтов проверяется одновременно.'));
		var sampleRow = field('Адресов на подсеть', sample, 'Только для HTTP/2: сколько адресов взять из каждой /24.');
		sec.appendChild(sampleRow);
		sec.appendChild(field('Только порт', port, '0 — все порты MASQUE.'));

		var tg = checkbox('tg', s.tg, 'Проверять Telegram через туннель');
		var yt = checkbox('yt', s.yt, 'Проверять YouTube через туннель');
		var tp = checkbox('tun_ping', s.tun_ping, 'Измерять задержку и обрывы внутри туннеля');
		sec.appendChild(field('Проверки', E('div', {}, [ tg.label, E('br'), yt.label, E('br'), tp.label ]),
			'YouTube: сайт и сеть, откуда идёт видео. Показывает, что YouTube открывается, но не скорость видео.'));

		var sites = E('input', { type: 'text', name: 'sites', 'class': 'cbi-input-text',
			value: String(s.sites || '').split(',').join(', '), placeholder: 'example.com, example.org' });
		sec.appendChild(field('Свои домены', sites,
			'До трёх, через запятую: откроется ли сайт через туннель. Пусто — не проверять.'));

		var syncProto = function() { sampleRow.style.display = proto.value === 'masque-h2' ? '' : 'none'; };
		proto.addEventListener('change', syncProto);
		syncProto();

		this.form = { proto: proto, sni: sni, pq: pq.box, ipv6_pool: v6pool.box, timeout: timeout,
			jobs: jobs, sample: sample, port: port, tg: tg.box, tun_ping: tp.box, yt: yt.box, sites: sites };
		sec.addEventListener('change', function() { self.save(); });

		var start = E('button', { 'class': 'btn cbi-button cbi-button-apply' }, 'Найти эндпоинты');
		var stop = E('button', { 'class': 'btn cbi-button cbi-button-reset', style: 'margin-left:8px' }, 'Остановить');
		stop.disabled = true;
		start.addEventListener('click', function() {
			var p = parseSites(sites.value);
			if (p.bad.length || p.list.length > 3) {
				ui.addNotification(null, E('p', {}, p.bad.length
					? 'Это не похоже на домен: ' + p.bad.join(', ') : 'Своих доменов может быть не больше трёх.'), 'error');
				return;
			}
			sites.value = p.list.join(', ');
			self.save().then(function(r) {
				if (r && r.error) { ui.addNotification(null, E('p', {}, r.error), 'error'); return; }
				return callScanStart().then(function(r2) {
					if (r2 && r2.error) { ui.addNotification(null, E('p', {}, r2.error), 'error'); return; }
					self.pollScan();
				});
			});
		});
		stop.addEventListener('click', function() { callScanStop(); });
		this.startBtn = start;
		this.stopBtn = stop;
		sec.appendChild(E('div', { style: 'margin:12px 0' }, [ start, stop ]));

		this.bar = E('div', { style: 'height:8px;background:#333;border-radius:4px;overflow:hidden;display:none' },
			E('div', { style: 'height:100%;width:0;background:#4a8;transition:width .3s' }));
		this.status = E('div', { style: 'margin:6px 0;color:#999' }, '');
		sec.appendChild(this.bar);
		sec.appendChild(this.status);
		this.resultsBox = E('div', {});
		sec.appendChild(this.resultsBox);
		return sec;
	},

	formValues: function() {
		var f = this.form;
		return {
			proto: f.proto.value,
			sni: String(f.sni.value || '').trim(),
			pq: f.pq.checked,
			ipv6_pool: f.ipv6_pool.checked,
			timeout: parseInt(f.timeout.value, 10) || 5,
			jobs: parseInt(f.jobs.value, 10) || 8,
			sample: parseInt(f.sample.value, 10) || 25,
			port: parseInt(f.port.value, 10) || 0,
			tg: f.tg.checked,
			tun_ping: f.tun_ping.checked,
			yt: f.yt.checked,
			sites: parseSites(f.sites.value).list.slice(0, 3).join(',')
		};
	},

	save: function() {
		var v = this.formValues();
		var ipv6 = this.ifV6 ? this.ifV6.checked : !!this.settings.ipv6;
		return callSave(v.proto, v.sni, v.pq, ipv6, v.ipv6_pool, v.timeout, v.jobs, v.sample, v.port, v.tg, v.tun_ping, v.yt, v.sites);
	},

	pollScan: function() {
		var self = this;
		this.startBtn.disabled = true;
		this.stopBtn.disabled = false;
		this.bar.style.display = '';
		var started = Date.now(), seen = false;
		var tick = function() {
			return callScanStat().then(function(st) {
				if (!st) return;
				if (st.running) seen = true;
				self.bar.firstChild.style.width = (st.percent || 0) + '%';
				self.status.textContent = st.running
					? ('Проверено ' + (st.done || 0) + ' из ' + (st.total || '?') + '…')
					: 'Готово.';
				if (st.running || (!seen && Date.now() - started < 15000)) return;
				poll.remove(tick);
				self.startBtn.disabled = false;
				self.stopBtn.disabled = true;
				self.bar.style.display = 'none';
				callResult().then(function(r) { self.showResult(r); });
				self.refreshLog();
			});
		};
		poll.add(tick, 2);
	},

	showResult: function(res) {
		var self = this, box = this.resultsBox;
		while (box.firstChild) box.removeChild(box.firstChild);
		var list = (res && res.endpoints) || [];
		var h2 = res && res.proto === 'masque-h2';
		if (!res || !res.proto) return;
		var head = E('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin:10px 0' });
		head.appendChild(E('strong', {}, 'Найдено: ' + list.length + (res.probed ? ' из ' + res.probed : '') +
			' (' + (h2 ? 'HTTP/2' : 'HTTP/3') + ')' + (res.saved ? ' — результат прошлого скана' : '')));
		var acts = E('div', { style: 'display:flex;gap:8px' });
		if (list.length) {
			var best = E('button', { 'class': 'btn cbi-button cbi-button-apply' }, 'Интерфейс с лучшим');
			best.addEventListener('click', function() { self.apply(withSpares(list[0].endpoint, list), h2); });
			acts.appendChild(best);
		}
		var clr = E('button', { 'class': 'btn cbi-button cbi-button-remove' }, 'Очистить');
		clr.addEventListener('click', function() { callClear().then(function() { self.showResult({}); }); });
		acts.appendChild(clr);
		head.appendChild(acts);
		box.appendChild(head);
		if (!list.length) {
			box.appendChild(E('p', {}, res.error_text || 'Ни один эндпоинт MASQUE не пропустил данные. Попробуйте другой протокол, SNI или порт.'));
			return;
		}
		var t = E('table', { 'class': 'table' });
		var hr = E('tr', { 'class': 'tr table-titles' });
		// Columns only for the checks this scan ran.
		var hasYt = list.some(function(r) { return r.youtube; });
		var hosts = [];
		list.forEach(function(r) {
			(r.sites || []).forEach(function(x) { if (hosts.indexOf(x.host) < 0) hosts.push(x.host); });
		});
		['Эндпоинт', 'Узел', 'Пинг', 'В туннеле', 'Telegram'].concat(hasYt ? [ 'YouTube' ] : [], hosts, [ '' ]).forEach(function(x) {
			hr.appendChild(E('th', { 'class': 'th' }, x));
		});
		t.appendChild(hr);
		list.forEach(function(r, i) {
			var tr = E('tr', { 'class': 'tr' });
			var ep = E('td', { 'class': 'td' }, E('code', {}, r.endpoint));
			if (i === 0) { ep.appendChild(document.createTextNode(' ')); ep.appendChild(badge('ЛУЧШИЙ', '#16a34a')); }
			if (r.torn) { ep.appendChild(document.createTextNode(' ')); ep.appendChild(badge('ОБРЫВ', '#b91c1c')); }
			tr.appendChild(ep);
			tr.appendChild(E('td', { 'class': 'td' }, (r.node || '?') + (r.country ? ' / ' + r.country : '')));
			tr.appendChild(E('td', { 'class': 'td' }, ms(r.ping_ms, 80, 150)));
			tr.appendChild(E('td', { 'class': 'td' }, r.measured ? ms(r.tun_ping_ms, 80, 150) : '—'));
			tr.appendChild(E('td', { 'class': 'td' }, r.tg_seen ? (r.tg_dcs || 0) + '/' + (r.tg_total || 5) : '—'));
			if (hasYt) tr.appendChild(E('td', { 'class': 'td' }, youtubeCell(r.youtube)));
			hosts.forEach(function(h) {
				tr.appendChild(E('td', { 'class': 'td' },
					siteCell((r.sites || []).filter(function(x) { return x.host === h; })[0])));
			});
			var td = E('td', { 'class': 'td', style: 'white-space:nowrap' });
			var use = E('button', { 'class': 'btn cbi-button cbi-button-apply', style: 'font-size:12px' }, 'В интерфейс');
			use.addEventListener('click', function() { self.apply(withSpares(r.endpoint, list), h2); });
			var cp = E('button', { 'class': 'btn cbi-button', style: 'font-size:12px;margin-left:4px',
				title: 'Конфиг для usque (usque socks -c config.json)' }, 'config.json');
			cp.addEventListener('click', function() { copyText(usqueConf(self.confBase, r.endpoint, h2), cp); });
			td.appendChild(use);
			td.appendChild(cp);
			tr.appendChild(td);
			t.appendChild(tr);
		});
		box.appendChild(t);
	},

	// ----------------------------------------------------------- interface --
	renderIface: function() {
		var self = this;
		var sec = E('div', { 'class': 'cbi-section' });
		sec.appendChild(E('h3', {}, 'Интерфейс ' + IFACE));
		sec.appendChild(E('p', { 'class': 'cbi-section-descr' },
			'Интерфейс «' + IFACE + '» со своей зоной файрвола. Маршрут по умолчанию через него не ставится: ' +
			'трафик в него направляют средствами маршрутизации на роутере (podkop, pbr и другими) или своим маршрутом. ' +
			'Создаётся кнопкой «В интерфейс» у результата скана.'));
		this.ifBody = E('div', {}, E('em', {}, 'Загрузка…'));
		sec.appendChild(this.ifBody);

		var v6 = checkbox('ipv6', this.settings.ipv6, 'Назначить интерфейсу и IPv6-адрес аккаунта');
		this.ifV6 = v6.box;
		v6.box.addEventListener('change', function() { self.save(); });
		sec.appendChild(E('div', { style: 'margin-top:8px' }, v6.label));

		var btns = E('div', { style: 'margin-top:8px;display:flex;gap:8px;flex-wrap:wrap' });
		this.defBtn = E('button', { 'class': 'btn cbi-button cbi-button-apply' }, 'Создать со стандартным эндпоинтом');
		this.defBtn.addEventListener('click', function() {
			var h2 = self.form && self.form.proto.value === 'masque-h2';
			self.apply(h2 ? '162.159.198.2:443,162.159.199.2:443' : '162.159.198.1:443,162.159.198.2:443,162.159.199.1:443', h2);
		});
		this.downBtn = E('button', { 'class': 'btn cbi-button cbi-button-reset' }, 'Отключить');
		this.downBtn.addEventListener('click', function() { callIfDown().then(function() { self.refreshIface(); }); });
		btns.appendChild(this.defBtn);
		btns.appendChild(this.downBtn);
		sec.appendChild(btns);
		return sec;
	},

	refreshIface: function() {
		var self = this;
		return callIfStatus().then(function(st) {
			var body = self.ifBody;
			if (!body || !st) return;
			while (body.firstChild) body.removeChild(body.firstChild);
			self.downBtn.disabled = !st.configured;
			if (!st.configured) {
				body.appendChild(E('p', {}, 'Интерфейс ещё не создан.'));
				return;
			}
			var state = st.up ? badge('ПОДКЛЮЧЁН', '#16a34a')
				: (st.pending ? badge('ПОДКЛЮЧАЕТСЯ', '#b45309') : badge(st.auto ? 'ОТКЛЮЧЁН' : 'ВЫКЛЮЧЕН', '#b91c1c'));
			var t = E('table', { 'class': 'table' });
			var row = function(k, v) {
				var tr = E('tr', { 'class': 'tr' });
				tr.appendChild(E('td', { 'class': 'td left', style: 'width:180px' }, k));
				var td = E('td', { 'class': 'td left' });
				td.appendChild(typeof v === 'string' ? document.createTextNode(v) : v);
				tr.appendChild(td);
				t.appendChild(tr);
			};
			row('Состояние', state);
			var eps = String(st.endpoint || '').split(/[\s,]+/).filter(function(x) { return x; });
			var cur = eps.indexOf(st.current) >= 0 ? st.current : eps[0];
			row('Эндпоинт', (cur || '—') + ' (' + (st.transport === 'h2' ? 'HTTP/2' : 'HTTP/3') + ')');
			if (eps.length > 1) row('Запасные', eps.filter(function(x) { return x !== cur; }).join(', '));
			if (st.sni) row('SNI', st.sni);
			row('Обмен ключами', st.pq ? 'пост-квантовый (X25519MLKEM768)' : 'P-256');
			if (st.address) row('Адрес', st.address + (st.device ? ' на ' + st.device : '') + (st.ipv6 ? ' + IPv6' : ''));
			if (st.up && st.uptime) row('Время работы', Math.floor(st.uptime / 60) + ' мин');
			if (st.error) row('Ошибка', st.error);
			if (!st.handler) row('netifd', 'протокол masque ещё не загружен — сеть перезапустится при создании интерфейса');
			body.appendChild(t);
			if (st.log) body.appendChild(E('pre', { style: 'max-height:160px;overflow:auto;font-size:11px;white-space:pre-wrap' }, st.log));
		}, function() {});
	},

	apply: function(endpoint, h2) {
		var self = this;
		var v = this.form ? this.formValues() : { sni: '', pq: false };
		var v6 = this.ifV6 ? this.ifV6.checked : false;
		var eps = endpoint.split(',');
		var what = eps[0] + (h2 ? ' (HTTP/2)' : ' (HTTP/3)') + (v.sni ? ', SNI ' + v.sni : '') +
			(v.pq ? ', пост-квантовый обмен ключами' : '') + (v6 ? ', с IPv6' : '') +
			(eps.length > 1 ? ', запасные ' + eps.slice(1).join(' и ') : '');
		if (!window.confirm('Создать или обновить интерфейс ' + IFACE + ': ' + what + '?')) return;
		return callApply(endpoint, h2 ? 'h2' : 'h3', v.sni, v.pq, v6).then(function(r) {
			if (!r || r.error) {
				ui.addNotification(null, E('p', {}, (r && r.error) || 'Не удалось создать интерфейс'), 'error');
				return;
			}
			ui.addNotification(null, E('p', {}, r.network_restart
				? 'Интерфейс ' + IFACE + ' создан. Сеть перезапускается, чтобы netifd подхватил протокол masque, — страница может ненадолго потерять связь.'
				: 'Интерфейс ' + IFACE + (r.created ? ' создан' : ' обновлён') + ' и подключается.'), 'info');
			window.setTimeout(function() { self.refreshIface(); }, 3000);
		});
	},

	// ----------------------------------------------------------------- log --
	renderLog: function() {
		var self = this;
		var sec = E('div', { 'class': 'cbi-section' });
		sec.appendChild(E('h3', {}, 'Журнал'));
		this.logBox = E('pre', { style: 'max-height:260px;overflow:auto;font-size:11px;white-space:pre-wrap' }, '');
		var btn = E('button', { 'class': 'btn cbi-button' }, 'Обновить');
		btn.addEventListener('click', function() { self.refreshLog(); });
		sec.appendChild(btn);
		sec.appendChild(this.logBox);
		this.refreshLog();
		return sec;
	},

	refreshLog: function() {
		var self = this;
		return callLog().then(function(r) {
			if (!r) return;
			self.logBox.textContent = [ r.register || '', r.scan || '', r.rpc || '' ].join('\n').trim() || 'Пусто.';
		});
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
