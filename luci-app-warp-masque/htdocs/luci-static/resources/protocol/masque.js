'use strict';
'require uci';
'require form';
'require network';

// LuCI's side of "proto masque" (/lib/netifd/proto/masque.sh). Without this file
// Network -> Interfaces says "Unsupported protocol type" and disables Edit.

function splitEndpoints(v) {
	return String(v || '').split(/[\s,]+/).filter(function(x) { return x.length > 0; });
}

function validEndpoint(v) {
	var m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$/);
	if (m) {
		for (var i = 1; i <= 4; i++)
			if (+m[i] > 255) return false;
		return +m[5] >= 1 && +m[5] <= 65535;
	}
	m = v.match(/^\[[0-9a-fA-F:]*:[0-9a-fA-F:]*\]:(\d{1,5})$/);
	return m != null && +m[1] >= 1 && +m[1] <= 65535;
}

return network.registerProtocol('masque', {
	getI18n: function() {
		return 'WARP MASQUE';
	},

	// The device carries the interface's own name (masque.sh cuts it to 15).
	getIfname: function() {
		return this._ubus('l3_device') || String(this.sid).substr(0, 15);
	},

	getPackageName: function() {
		return 'luci-app-warp-masque';
	},

	isFloating: function() {
		return true;
	},

	isVirtual: function() {
		return true;
	},

	getDevices: function() {
		return null;
	},

	containsDevice: function(ifname) {
		return network.getIfnameOf(ifname) == this.getIfname();
	},

	renderFormOptions: function(s) {
		var o;

		o = s.taboption('general', form.DynamicList, 'endpoint', 'Эндпоинты',
			'IP:порт. Первый – основной, следующие – запасные: на них туннель переходит, если текущий не отвечает. ' +
			'Рабочие адреса находит сканер: Службы → WARP MASQUE.');
		o.placeholder = '162.159.198.1:443';
		o.cfgvalue = function(section_id) {
			return splitEndpoints(uci.get('network', section_id, 'endpoint'));
		};
		o.write = function(section_id, value) {
			uci.set('network', section_id, 'endpoint', L.toArray(value).join(','));
		};
		o.validate = function(section_id, value) {
			return (value == null || value === '' || validEndpoint(value))
				? true : 'Нужен IP-адрес с портом, например 162.159.198.1:443';
		};

		o = s.taboption('general', form.ListValue, 'transport', 'Протокол');
		o.value('h3', 'HTTP/3 (QUIC)');
		o.value('h2', 'HTTP/2 (TCP)');
		o.default = 'h3';
		o.rmempty = false;

		// Switching the protocol here keeps the endpoints, and those found for
		// HTTP/3 may all be .1 addresses.
		o = s.taboption('general', form.DummyValue, '_h2note', 'Адреса для HTTP/2');
		o.depends('transport', 'h2');
		o.default = 'Адреса 162.159.198.1 и 162.159.199.1 по HTTP/2 не работают. Укажите 162.159.198.2:443 ' +
			'и 162.159.199.2:443 или найденные сканером по HTTP/2.';

		o = s.taboption('general', form.Value, 'sni', 'SNI', 'Пусто – стандартный. Другое имя иногда проходит DPI.');
		o.placeholder = 'consumer-masque.cloudflareclient.com';
		o.datatype = 'hostname';

		o = s.taboption('general', form.Flag, 'ipv6', 'IPv6', 'Назначить интерфейсу и IPv6-адрес аккаунта.');

		o = s.taboption('general', form.Flag, 'pq', 'Пост-квантовый обмен ключами',
			'X25519MLKEM768. Если с ним подключиться не удаётся, туннель сам переходит на P-256.');

		o = s.taboption('advanced', form.Value, 'mtu', 'MTU');
		o.placeholder = '1280';
		o.datatype = 'range(1280,1500)';

		// LuCI adds its own "Use default gateway" to every protocol, ticked when
		// the option is absent, and drops the option when it is ticked. For masque
		// an absent option means "no default route", so show it unticked and always
		// write the choice down.
		var taboption = s.taboption;
		s.taboption = function(tab, cls, name) {
			var opt = taboption.apply(this, arguments);
			if (name === 'defaultroute') {
				opt.rmempty = false;
				opt.cfgvalue = function(section_id) {
					return uci.get('network', section_id, 'defaultroute') || '0';
				};
			}
			return opt;
		};
	}
});
