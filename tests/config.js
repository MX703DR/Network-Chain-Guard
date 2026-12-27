'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const source=fs.readFileSync(__dirname+'/../bin/box-coexist.js','utf8');
const apply=(cfg,override='')=>JSON.parse(JSON.stringify(vm.runInNewContext(
  source.replace('  // VPN_UNDERLAY',override)+'\nmain(config)',{config:structuredClone(cfg)})));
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
console.log('Original DNS, opt-in overrides and sniffer tests passed');
