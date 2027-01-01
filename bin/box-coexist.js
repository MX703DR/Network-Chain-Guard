function main(config) {
  var physical = '';
  var local = {};
  var redir = false, inspectWeb = false;
  // VPN_UNDERLAY
  if (physical) config['interface-name'] = physical;
  config['external-controller'] = '127.0.0.1:9090';

  // Do not ship resolver lists, outbound names or subscription-specific rules.
  // Optional preferences are JSON data injected locally at sync time.
  var dns = config.dns || {};
  var policy = dns['nameserver-policy'] || {};
  var strings = function(list) {
    return Array.isArray(list) ? list.filter(function(item) {
      return typeof item === 'string' && item.length > 0;
    }) : [];
  };
  var directDns = strings(local.direct);
  var remoteDns = strings(local.remote);
  var bootstrap = strings(local.bootstrap);
  var has = function(obj, key) { return Object.prototype.hasOwnProperty.call(obj, key); };
  if (bootstrap.length) {
    dns.enable = true;
    if (!strings(dns.nameserver).length) dns.nameserver = bootstrap.slice();
    if (!strings(dns['proxy-server-nameserver']).length) dns['proxy-server-nameserver'] = bootstrap.slice();
  }
  if (local.loopback === true) {
    dns.enable = true;
    dns.listen = '127.0.0.1:1053';
  }
  if (typeof local.ipv6 === 'boolean') dns.ipv6 = local.ipv6;
  var localResolvers = strings(dns.nameserver);
  var groups = Object.create(null);
  (config['proxy-groups'] || []).forEach(function(group) { groups[group.name] = group; });
  var proxyGroup = local.group && groups[local.group];
  var privateZones = ['+.lan', '+.local', '+.home.arpa'];
  if (directDns.length) {
    // Only rewrite the original array policies. Generated remote policies and
    // interface-specific VPN overrides must keep their own resolver paths.
    if (local.replacePolicy === true) {
      Object.keys(policy).forEach(function(key) {
        if (Array.isArray(policy[key]) && privateZones.indexOf(key) < 0) {
          policy[key] = directDns.slice();
        }
      });
    }
    dns['direct-nameserver'] = directDns.slice();
    dns['direct-nameserver-follow-policy'] = true;
  }
  // VPN_DNS_POLICIES
  if (proxyGroup && localResolvers.length && remoteDns.length) {
    var outbound = '#' + encodeURIComponent(proxyGroup.name);
    var viaProxy = remoteDns.map(function(url) { return url + outbound; });
    var directGroups = strings(local.directGroups);
    var isDirect = function(exit) {
      return exit === 'DIRECT' || directGroups.indexOf(exit) >= 0;
    };
    var routes = [];
    var regions = Object.create(null);
    var terminal = '';
    // Android may share DNS results across UIDs even when some UIDs bypass TUN.
    // Infer the direct region only from unconditional destination rules.
    (config.rules || []).some(function(rule) {
      var p = rule.split(',').map(function(part) { return part.trim(); });
      var type = p[0].toUpperCase();
      if (type === 'MATCH' || type === 'FINAL') {
        terminal = p[1];
        return true;
      }
      if (type === 'GEOIP' && p.length === 3 && /^[a-z]{2}$/i.test(p[1]) && isDirect(p[2])) {
        regions[p[1].toUpperCase()] = true;
      }
      if ((type === 'DOMAIN' || type === 'DOMAIN-SUFFIX') && p.length === 3 &&
          /^[a-z0-9][a-z0-9.-]*$/i.test(p[1])) {
        routes.push([type === 'DOMAIN-SUFFIX', p[1].toLowerCase(), p[2]]);
      }
      return false;
    });
    var codes = Object.keys(regions);
    var split = directDns.length > 0 && codes.length === 1 && terminal && !isDirect(terminal) &&
      groups[terminal] && !strings(dns.fallback).length && !dns['fallback-filter'];
    dns.nameserver = viaProxy;
    if (split) {
      // Let the native resolver check both A and AAAA against the same GeoIP
      // database the routing engine uses. Do not race both DNS paths.
      dns.nameserver = directDns.slice();
      dns.fallback = viaProxy;
      dns['fallback-filter'] = {geoip: true, 'geoip-code': codes[0]};
      dns['fallback-lazy-query'] = true;
    }
    var viaDirect = directDns.length && (split || local.replacePolicy === true) ? directDns : localResolvers;
    privateZones.forEach(function(key) {
      if (!has(policy, key)) policy[key] = localResolvers.slice();
    });
    // Respect first-match routing. An earlier suffix covers later children;
    // an earlier exact match still allows a later suffix for its subdomains.
    var seen = Object.create(null);
    routes.forEach(function(row) {
      var name = row[1], key = (row[0] ? '+.' : '') + name;
      if (seen[key] || has(policy, key)) return;
      for (var suffix = name; suffix; ) {
        if (seen['+.' + suffix] || has(policy, '+.' + suffix)) return;
        var dot = suffix.indexOf('.');
        if (dot < 0) break;
        suffix = suffix.slice(dot + 1);
      }
      seen[key] = true;
      if (isDirect(row[2])) policy[key] = viaDirect.slice();
      else if (split && groups[row[2]]) policy[key] = viaProxy.slice();
    });
  }
  if (redir) {
    dns['enhanced-mode'] = 'redir-host';
    config.profile = config.profile || {};
    config.profile['store-fake-ip'] = false;
  }
  if (local.rememberSelection === true) {
    config.profile = config.profile || {};
    config.profile['store-selected'] = true;
  }
  if (inspectWeb) {
    config.sniffer = config.sniffer || {};
    config.sniffer.enable = true;
    config.sniffer['parse-pure-ip'] = true;
    config.sniffer['override-destination'] = false;
    config.sniffer.sniff = {HTTP: {ports: [80, '8080-8880']}, TLS: {ports: [443, 8443]}, QUIC: {ports: [443, 8443]}};
  }
  // Give explicitly direct subscriptions a physical path, including DNS bootstrap.
  // Keep subscriptions assigned to a proxy or group on their chosen outbound.
  config.proxies = config.proxies || [];
  var providers = config['proxy-providers'] || {};
  var directName = 'NCG-Provider-Direct';
  var direct = {name: directName, type: 'direct', 'routing-mark': 131072};
  if (physical) direct['interface-name'] = physical;
  var added = false;
  Object.keys(providers).forEach(function(key) {
    var provider = providers[key];
    if (provider.type !== 'http' || provider.proxy !== 'DIRECT') return;
    var host = /^https?:\/\/([a-z0-9.-]+)(?::[0-9]+)?(?:\/|$)/i.exec(provider.url || '');
    if (!host) return;
    if (!added) {
      config.proxies.push(direct);
      added = true;
    }
    provider.proxy = directName;
    if (directDns.length) policy[host[1].toLowerCase()] = directDns.map(function(url) {
      return url + '#' + directName;
    });
  });
  // Match the original connection first, then pass its outbound policy
  // to the local bridge. The bridge returns filtered traffic to that policy.
  var webOutbounds = Object.create(null);
  var webOriginals = config.rules.slice();
  config.listeners = config.listeners || [];
  config['sub-rules'] = config['sub-rules'] || {};
  var webKnown = Object.create(null);
  ['DIRECT'].concat((config['proxy-groups'] || []).map(function(group) { return group.name; }),
    config.proxies.map(function(proxy) { return proxy.name; })).forEach(function(name) { webKnown[name] = true; });
  var webFiltered = webOriginals.map(function(rule) {
    var fields = rule.split(',');
    var target = fields.length - 1;
    while (target > 0 && /^(no-resolve|src)$/.test(fields[target].trim())) target--;
    var exit = fields[target].trim();
    if (!webKnown[exit]) return rule;
    if (!webOutbounds[exit]) {
      var port = 39101 + Object.keys(webOutbounds).length;
      if (port > 39355) throw new Error('Too many HTTPS filtering outbounds');
      var name = 'AdGuard Web ' + port;
      webOutbounds[exit] = name;
      config.proxies.push({
        name: name, type: 'http', server: '127.0.0.1', port: 39100, 'interface-name': 'lo',
        headers: {'X-Box-Exit': String(port)}
      });
      config.listeners.push({
        name: 'adguard-return-' + port, type: 'socks', listen: '127.0.0.1',
        port: port, udp: false, users: [], proxy: exit
      });
    }
    fields[target] = webOutbounds[exit];
    return fields.join(',');
  });
  config['sub-rules']['adguard-web'] = webFiltered;
  var webConditions = [
    '(IN-TYPE,TUN)', '(NETWORK,TCP)', '(DST-PORT,80/443)', '(NOT,((GEOIP,LAN,no-resolve)))',
    '(RULE-SET,adguard-bridge-ready)',
    '(NOT,((RULE-SET,adguard-app-exclusions)))',
    '(NOT,((RULE-SET,adguard-app-filtering-exceptions)))'
  ];
  config['rule-providers'] = config['rule-providers'] || {};
  config['rule-providers']['adguard-bridge-ready'] = {
    type: 'file', behavior: 'classical', format: 'yaml',
    path: './adguard-bridge-ready.yaml'
  };
  config['rule-providers']['adguard-app-exclusions'] = {
    type: 'file', behavior: 'classical', format: 'yaml',
    path: './adguard-app-exclusions.yaml'
  };
  config['rule-providers']['adguard-app-filtering-exceptions'] = {
    type: 'file', behavior: 'classical', format: 'yaml',
    path: './adguard-app-filtering-exceptions.yaml'
  };
  config.rules = [
    'SUB-RULE,(AND,(' + webConditions.join(',') + ')),adguard-web'
  ].concat(webOriginals);
  if (Object.keys(policy).length) dns['nameserver-policy'] = policy;
  if (Object.keys(dns).length) config.dns = dns;
  return config;
}
