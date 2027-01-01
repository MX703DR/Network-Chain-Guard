'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const source=fs.readFileSync(__dirname+'/../bin/box-coexist.js','utf8');
const apply=(cfg,override='')=>JSON.parse(JSON.stringify(vm.runInNewContext(
  source.replace('  // VPN_UNDERLAY',()=>override)+'\nmain(config)',{config:structuredClone(cfg)})));
const raw={rules:['MATCH,DIRECT'],'proxy-groups':[{name:'Test',type:'select'}]};
const fresh=apply(raw);
for(const key of ['dns','profile','sniffer'])assert(!(key in fresh),key);
const custom={...raw,dns:{enable:true,nameserver:['192.0.2.1'],'enhanced-mode':'fake-ip',
  'nameserver-policy':{'+.example.org':['192.0.2.2']}},sniffer:{enable:false},profile:{'store-selected':false}};
const kept=apply(custom);
for(const key of ['dns','profile','sniffer'])assert.deepEqual(kept[key],custom[key]);
const opts={group:'Test',remote:['https://resolver.invalid/dns-query'],direct:['192.0.2.3']};
const changed=apply(custom,"redir=true; inspectWeb=true; local="+JSON.stringify(opts)+";");
assert.equal(changed.dns['enhanced-mode'],'redir-host');
assert.equal(changed.dns.nameserver[0],opts.remote[0]+'#Test');
assert.equal(changed.dns['direct-nameserver'][0],opts.direct[0]);
assert.equal(changed.sniffer.enable,true);
assert.deepEqual(changed.dns['nameserver-policy']['+.example.org'],['192.0.2.2']);
const multi={
  ...custom,
  'proxy-groups':[{name:'Local',type:'select'},{name:'Remote Group',type:'select'}],
  rules:[
    'DOMAIN-SUFFIX,protected.example.org,Remote Group',
    'DOMAIN,a.branch.example,Remote Group',
    'DOMAIN-SUFFIX,branch.example,Local',
    'DOMAIN,late.branch.example,Remote Group',
    'DOMAIN-SUFFIX,plain.example,DIRECT',
    'DOMAIN,EXACT.example,DIRECT',
    'DOMAIN,exact.example,Remote Group',
    'DOMAIN-SUFFIX,forced.example,Remote Group',
    'DOMAIN-SUFFIX,sub.forced.example,DIRECT',
    'GEOIP,DE,Local',
    'MATCH,Remote Group',
    'DOMAIN,too-late.example,DIRECT'
  ]
};
const prefs={...opts,group:'Remote Group',directGroups:['Local']};
const opt=(o={})=>'local='+JSON.stringify({...prefs,...o})+';';
const via=[opts.remote[0]+'#Remote%20Group'];
const active=apply(multi,opt());
const dns=active.dns, map=dns['nameserver-policy'];
assert.deepEqual(dns.nameserver,prefs.direct);
assert.deepEqual(dns.fallback,via);
assert.equal(dns['fallback-lazy-query'],true);
assert.deepEqual(dns['fallback-filter'],{geoip:true,'geoip-code':'DE'});
assert.deepEqual(map['+.example.org'],['192.0.2.2']);
assert(!map['+.protected.example.org']);
assert.deepEqual(map['a.branch.example'],via);
assert.deepEqual(map['+.branch.example'],prefs.direct);
assert(!map['late.branch.example']);
assert.deepEqual(map['exact.example'],prefs.direct);
assert.deepEqual(map['+.plain.example'],prefs.direct);
assert.deepEqual(map['+.forced.example'],via);
assert(!map['+.sub.forced.example']);
assert(!map['too-late.example']);
assert.deepEqual(active.rules.slice(1),multi.rules);
assert.deepEqual(apply(multi,opt({replacePolicy:true})).dns['nameserver-policy']['+.forced.example'],via);
const both=apply({...multi,rules:['GEOIP,fr,DIRECT','MATCH,Remote Group']},opt());
assert.equal(both.dns['fallback-filter']['geoip-code'],'FR');
assert.deepEqual(both.dns.nameserver,prefs.direct);
assert.deepEqual(apply({...multi,tun:{'exclude-uid':[10101]}},opt()).dns,dns);
for(const rules of [
  ['MATCH,Remote Group'],
  ['GEOIP,FR,DIRECT','GEOIP,DE,Local','MATCH,Remote Group'],
  ['GEOIP,FR,DIRECT,src','MATCH,Remote Group'],
  ['GEOIP,FR,DIRECT,no-resolve','MATCH,Remote Group'],
  ['GEOIP,FR,DIRECT','MATCH,Local'],
  ['MATCH,Remote Group','GEOIP,FR,DIRECT']
]){
  const other=apply({...multi,rules},opt()).dns;
  assert.deepEqual(other.nameserver,via);
  assert(!other.fallback);
}
for(const extra of [{direct:[]},{remote:[]},{group:'missing'}]){
  assert(!apply(multi,opt(extra)).dns.fallback);
}
const retained=apply({...multi,dns:{...custom.dns,fallback:['192.0.2.56'],'fallback-filter':{geoip:false}}},opt());
assert.deepEqual(retained.dns.fallback,['192.0.2.56']);
assert.deepEqual(retained.dns['fallback-filter'],{geoip:false});
const vpn=vm.runInNewContext(source.replace('  // VPN_UNDERLAY',opt({replacePolicy:true}))
  .replace('  // VPN_DNS_POLICIES',"policy['+.forced.example']='192.0.2.77#tun5';")+'\nmain(config)',
  {config:structuredClone(multi)});
assert.equal(vpn.dns['nameserver-policy']['+.forced.example'],'192.0.2.77#tun5');
assert(!vpn.dns['nameserver-policy']['+.sub.forced.example']);
const provider=apply({...multi,'proxy-providers':{
  first:{type:'http',proxy:'DIRECT',url:'https://source.example/test'},
  second:{type:'http',proxy:'Remote Group',url:'https://another.example/test'}
}},opt());
assert.deepEqual(provider.dns['nameserver-policy']['source.example'],[opts.direct[0]+'#NCG-Provider-Direct']);
assert.equal(provider['proxy-providers'].second.proxy,'Remote Group');
console.log('DNS routes, region inference, rule priority, provider bootstrap, VPN, opt-in and sniffer tests passed');
