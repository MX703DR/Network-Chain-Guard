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
  var proxyGroup = (config['proxy-groups'] || []).find(function(group) {
    return local.group && group.name === local.group;
  });
  if (proxyGroup && localResolvers.length && remoteDns.length) {
    var directGroups = strings(local.directGroups);
    var seen = Object.create(null);
    var addLocalPolicy = function(key) {
      if (!Object.prototype.hasOwnProperty.call(policy, key)) {
        policy[key] = localResolvers.slice();
      }
    };
    ['+.lan', '+.local', '+.home.arpa'].forEach(addLocalPolicy);
    (config.rules || []).forEach(function(rule) {
      var parts = rule.split(',').map(function(part) { return part.trim(); });
      var type = parts[0];
      if (type !== 'DOMAIN' && type !== 'DOMAIN-SUFFIX') return;
      if (!/^[a-z0-9][a-z0-9.-]*$/i.test(parts[1])) return;
      var key = (type === 'DOMAIN-SUFFIX' ? '+.' : '') + parts[1].toLowerCase();
      if (seen[key]) return;
      seen[key] = true;
      if (parts[2] === 'DIRECT' || directGroups.indexOf(parts[2]) >= 0) addLocalPolicy(key);
    });
    var outbound = '#' + encodeURIComponent(proxyGroup.name);
    dns.nameserver = remoteDns.map(function(url) { return url + outbound; });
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
  if (directDns.length) {
    if (local.replacePolicy === true) {
      Object.keys(policy).forEach(function(key) {
        if (Array.isArray(policy[key]) && key !== '+.lan' && key !== '+.local' && key !== '+.home.arpa') {
          policy[key] = directDns.slice();
        }
      });
    }
    dns['direct-nameserver'] = directDns.slice();
    dns['direct-nameserver-follow-policy'] = true;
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
  // VPN_DNS_POLICIES

  if (Object.keys(policy).length) dns['nameserver-policy'] = policy;
  if (Object.keys(dns).length) config.dns = dns;
  return config;
}
