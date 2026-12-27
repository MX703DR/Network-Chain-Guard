'use strict';
const $=id=>document.getElementById(id);
const paths={
 external:'M14 3h7v7m-11 4L21 3M10 5H4v15h15v-6',
 apps:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 map:'M9 3h6v5H9zM2 16h7v5H2zM15 16h7v5h-7zM12 8v4m-6.5 4v-4h13v4',
 checklist:'M4 5l1.5 1.5L8 4m3 1h10M4 12l1.5 1.5L8 11m3 1h10M4 19l1.5 1.5L8 18m3 1h10',
 log:'M3 4h18v16H3zM7 9l3 3-3 3m6 0h4',
 settings:'M3 7h3m6 0h9M3 17h9m6 0h3M6 7a3 3 0 1 0 6 0 3 3 0 1 0-6 0m6 10a3 3 0 1 0 6 0 3 3 0 1 0-6 0',
 refresh:'M20 5v5h-5m5 0a8.5 8.5 0 1 0-.7 6',
 right:'m9 5 7 7-7 7',close:'M6 6l12 12M6 18 18 6',
 info:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 11v5m0-9v.3',
 shield:'M12 2 3.5 5v6c0 5 4 9 8.5 11 4.5-2 8.5-6 8.5-11V5zM8.5 12l2.5 2.5 5-5',
 lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 4v3',
 box:'m12 2 9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5',
 route:'M6 15a3 3 0 1 0 0 6 3 3 0 1 0 0-6M18 3a3 3 0 1 0 0 6 3 3 0 1 0 0-6M9 18h8a3 3 0 1 0 0-6H7a3 3 0 1 1 0-6h8',
 branch:'M7 3v18m0-6c0-7 10-2 10-9V3m-3 3 3-3 3 3M4 6l3-3 3 3',
 wifi:'M2 8a15 15 0 0 1 20 0M5.5 12a10 10 0 0 1 13 0M9 16a5 5 0 0 1 6 0m-3 4v-.2',
 signal:'M4 20v-3m5 3v-8m6 8V7m5 13V3',
 search:'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0M16 16l5 5',
 copy:'M9 9h12v12H9zM15 6V3H3v12h3',system:'M4 4h16v6H4zM4 14h16v6H4zM8 7h.1M8 17h.1',
 routing:'M2 12h5l3-8 4 16 3-8h5',filter:'M3 4h18l-7 9v6l-4 2v-8z',vpn:'M3 12h18M12 2a10 10 0 1 1 0 20 10 10 0 0 1 0-20M12 2q-9 10 0 20 9-10 0-20',
 alert:'M12 3 2 21h20zM12 10v4m0 3v.3',pause:'M8 5v14m8-14v14',play:'M6 4l14 8-14 8z'
};
const NS='http://www.w3.org/2000/svg';
function svg(name,attrs) {
  const e=document.createElementNS(NS,name);
  for(const [k,v] of Object.entries(attrs)) e.setAttribute(k,v);
  return e;
}
function icon(key){
  const el=svg('svg',{class:'icon',viewBox:'0 0 24 24','aria-hidden':'true'});
  el.append(svg('path',{d:paths[key]||paths.info}));
  return el;
}
function el(tag,cls='',...contents){
  const node=document.createElement(tag);
  node.className=cls;
  node.append(...contents);
  return node;
}
function set(id,text){$(id).textContent=text}
const stateNames={ok:'正常',issue:'需检查',idle:'待命'};
const groupNames={...Guard.areas,ip4:'IPv4 规则',ip6:'IPv6 规则'};
function drawMap(flow){
  const canvas=$('paths'), root=$('map').getBoundingClientRect();
  if(!root.width) return;
  const points={};
  for(const id in flow.nodes){
    const b=$(id).getBoundingClientRect();
    points[id]={x:b.x-root.x+b.width/2,top:b.top-root.y,bottom:b.bottom-root.y};
  }
  const active=flow.path.slice(1).map((v,i)=>flow.path[i]+' '+v);
  const normal=['source box','source vpn','box ag','ag out','ag system','out net','system net'];
  const parts=[];
  for(const edge of normal.filter(edge=>!active.includes(edge)).concat(active)){
    const [from,to]=edge.split(' '),a=points[from],b=points[to];
    const on=active.includes(edge),x=a.x,y=a.bottom,u=b.x,v=b.top-2,mid=(v+y)/2;
    let d='M'+x+' '+y+' C'+x+' '+mid+' '+u+' '+mid+' '+u+' '+v;
    if(edge==='source system'){
      const right=points.system.x;
      d='M'+x+' '+y+' V'+(points.ag.top-9)+' Q'+x+' '+(points.ag.top-4)+' '+(x+8)+' '+(points.ag.top-4)+' H'+(right-6)+' Q'+right+' '+(points.ag.top-4)+' '+right+' '+points.ag.top+' V'+v;
    }
    parts.push(svg('path',{d,class:'wire'+(on?' on':'')}));
    if(on){
      parts.push(svg('path',{d,class:'wire flow'}));
      parts.push(svg('path',{d:'M'+(u-4)+' '+(v-4)+' l4 4 4-4',class:'wire on'}));
    }
  }
  canvas.replaceChildren(...parts);
}
function renderMap(flow,choice){
  for(const [key,[ico,title,hint,detail,available,alert]] of Object.entries(flow.nodes)){
    const node=$(key);
    node.className='node'+(flow.path.includes(key)?' on':'')+(available?' available':'')+(alert?' alert':'');
    node.replaceChildren(icon(ico),el('span','',el('b','',title),el('small','',hint)));
    node.onclick=()=>sheet(title,detail);
  }
  set('scope',choice==='vpn'?'Android VPN':'TCP · 80 / 443');
  document.querySelectorAll('[data-route]').forEach(e=>e.setAttribute('aria-pressed',e.dataset.route===choice));
  set('routeNote',flow.note);
  drawMap(flow);
}
function eventRow(e){
  const label=Guard.areas[e.area]||'系统';
  return el('div','evt',el('span','eventIcon '+(e.level==='warn'?'issue':'ok'),icon(e.level==='warn'?'alert':e.area)),
    el('div','',el('b','',e.title),el('small','',label+(e.detail?' · '+e.detail:''))),el('time','',e.time.slice(11)));
}
function chips(id,items,choice,fn){
  const list=Object.entries(items).map(([key,label])=>{
    const node=el('button','',label);
    node.setAttribute('aria-pressed',choice===key);
    node.onclick=()=>fn(key);
    return node;
  });
  $(id).replaceChildren(...list);
}
function renderOverview(m,choice) {
  const {counts,d}=m;
  set('device',m.profile+'  /  '+(d.link||'无网卡'));
  set('headline',m.net);
  const warn=!!counts.issue||!d.link;
  $('health').className='badge '+(warn?'issue':'ok');
  $('health').replaceChildren(icon(warn?'alert':'shield'),counts.issue?counts.issue+' 项需检查':d.link?'运行正常':'等待网络');
  renderMap(Guard.topology(m,choice),choice);
  $('counts').replaceChildren(...Object.entries(counts).map(([key,n])=>{
    const b=el('button','count '+key,el('strong','',String(n)),el('span','',stateNames[key]));
    b.onclick=()=>go('rules',key);
    return b;
  }));
  const metric=(ico,label,text)=>el('div','metric',icon(ico),el('span','',label),el('span','',text));
  $('stats').replaceChildren(
    metric('box','Box',m.b?(d.mode==='rule'?'规则模式':d.mode||'运行中'):d.box?'隧道待检查':'已关闭'),
    metric('shield','AdGuard',m.a?'端口 '+d.port:m.f.bypass?'临时旁路':'未接管'),
    metric('vpn','系统 VPN',m.v?d.tunnels.join('、'):'未连接'),
    metric('route','桥接规则命中',m.f.hits+' 次'));
  $('recent').replaceChildren(...(d.events.length?d.events.map(eventRow):[el('div','empty','等待首条模块事件')]));
}
function renderRules(m,filter){
  const {rows,counts}=m;
  set('ruleSub','共 '+rows.length+' 项检查。点击规则查看依据，未触发的规则显示为待命。');
  chips('ruleFilters',{all:'全部',ok:'正常 '+counts.ok,issue:'需检查 '+counts.issue,idle:'待命 '+counts.idle},filter,choice=>go('rules',choice));
  const open=new Set([...document.querySelectorAll('details[open]')].map(d=>d.dataset.rule));
  const groups=new Map();
  for (const row of rows) {
    if(filter!=='all'&&row.status!==filter) continue;
    const group=row.group;
    if(!groups.has(group)) groups.set(group,el('div','card group',el('h3','',icon(group.startsWith('ip')?'routing':group),groupNames[group])));
    const item=el('details','',el('summary','ruleHead',el('span','',row.name),el('span','pill '+row.status,stateNames[row.status]),icon('right')),el('p','detail',row.detail));
    item.dataset.rule=group+row.name;
    item.open=open.has(item.dataset.rule);
    groups.get(group).append(item);
  }
  $('ruleList').replaceChildren(...(groups.size?[...groups.values()]:[el('div','card empty','没有符合条件的规则')]));
}
