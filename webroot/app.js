'use strict';
const control='/system/bin/sh /data/adb/modules/network_chain_guard/bin/webui.sh ';
const allowed=new Set(['status','events','homes','open-box','releases','update']);
for(const opt of Object.keys(Guard.options)) for(const value of ['0','1']) allowed.add('set '+opt+' '+value);
let serial=0,settingsSignature='';
function request(command){
  return new Promise((resolve,reject)=>{
    if(!allowed.has(command)&&!/^user [1-9][0-9]{0,4} [01]$/.test(command)&&!/^home (add|remove) (?:[0-9a-f]{2}){1,32}$/.test(command)) return reject(Error('不支持此操作'));
    if(!window.ksu || typeof window.ksu.exec!=='function') return reject(Error('请在 KernelSU 或 SukiSU 的模块 WebUI 中打开，以读取本机状态。'));
    const key='__ncg'+(++serial);
    const timer=setTimeout(()=>{delete window[key];reject(Error('读取超时，请检查 Root 授权并刷新。'))},12000);
    window[key]=(code,out)=>{
      clearTimeout(timer);delete window[key];
      if(+code===0) resolve(String(out||''));
      else reject(Error(({2:'参数不合法',3:'本机禁止自动启停 Box',4:'设备正忙，请重试',5:'写入配置失败',6:'请先启动 Box 并确认本机面板可用',7:'无法打开浏览器',8:'无法读取 GitHub 更新信息，请稍后重试',9:'缺少 Root 权限'})[code]||'执行失败，返回码 '+Number(code)));
    };
    try{window.ksu.exec(control+command,'{}',key)}
    catch(e){clearTimeout(timer);delete window[key];reject(Error('管理器未提供可用的 WebUI 接口'))}
  });
}
function pref(key,val){
  try{
    if(val!==undefined) localStorage.setItem('ncg.'+key,val);
    return localStorage.getItem('ncg.'+key);
  }catch(e){return null}
}
let model,tab='overview',choice='web',ruleFilter='all',logFilter='all',logs=[],shown=[],paused=false,updating=false,writing=false;
let toastTimer,timer,again=false;
let homes='',draft='',latest='';
let interval=Number(pref('interval')??10),theme=pref('theme')||'dark';
if(![0,5,10,30].includes(interval)) interval=10;
const light=matchMedia('(prefers-color-scheme: light)');
function applyTheme(){
  const isLight=theme==='light'||(theme==='system'&&light.matches);
  document.documentElement.classList.toggle('light',isLight);
  document.querySelector('meta[name="theme-color"]').content=isLight?'#f1f5fa':'#090f19';
}
applyTheme();
light.addEventListener('change',applyTheme);
function toast(msg){
  set('toast',msg);$('toast').hidden=false;clearTimeout(toastTimer);
  toastTimer=setTimeout(()=>$('toast').hidden=true,2850);
}
function sheet(title,body,action){
  set('sheetTitle',title);set('sheetText',body);
  $('confirm').hidden=!action;
  $('confirm').onclick=()=>{$('sheet').close();if(action)action()};
  $('sheet').showModal();
}
function go(to,filter='all'){
  const next=to!==tab;
  tab=to;
  if(tab==='rules')ruleFilter=filter;
  document.querySelectorAll('nav button').forEach(b=>{
    if(b.dataset.go===to)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');
  });
  if(next)window.scrollTo(0,0);
  render();
  if(tab!=='settings'){homes='';draft='';settingsSignature='';$('options').replaceChildren()}
  if(next&&((tab==='logs'&&!paused)||tab==='settings')) refresh();else schedule();
}
function renderLogs(){
  const q=$('query').value.trim().toLowerCase();
  const filters={all:'全部',warn:'异常',routing:'路由',filter:'过滤',box:'Box',vpn:'VPN',system:'服务',settings:'设置'};
  chips('logFilters',filters,logFilter,key=>{logFilter=key;renderLogs()});
  shown=logs.filter(l=>(logFilter==='all'||l.area===logFilter||l.level===logFilter)&&
    [l.time,l.title,l.detail,Guard.areas[l.area]].join(' ').toLowerCase().includes(q));
  set('total',shown.length+' 条事件');
  $('copy').disabled=!shown.length;
  $('pause').replaceChildren(icon(paused?'play':'pause'),paused?'继续更新':'暂停更新');
  const children=[];
  let previous='';
  for(const e of shown){
    const day=e.time.slice(0,10);
    if(day!==previous){children.push(el('div','small',day));previous=day}
    children.push(eventRow(e));
  }
  $('records').replaceChildren(...(children.length?children:[el('div','empty',logs.length?'没有匹配的事件':'暂无事件')]));
}
async function copy(){
  const text=shown.map(l=>[l.time,Guard.areas[l.area],l.title,l.detail].join(' ')).join('\n');
  try{
    await navigator.clipboard.writeText(text);toast('已复制 '+shown.length+' 条事件');
  }catch(e){
    const t=el('textarea');t.value=text;document.body.append(t);t.select();
    const ok=document.execCommand('copy');t.remove();
    if(ok)toast('已复制事件');else sheet('长按选择并复制',text);
  }
}
function setting(title,desc,control){
  return el('div','setting',el('div','',el('b','',title),el('p','',desc)),control);
}
function select(label,opts,value,change){
  const s=el('select');s.setAttribute('aria-label',label);
  for(const [k,text] of opts){const o=el('option','',text);o.value=k;s.append(o)}
  s.value=String(value);s.onchange=()=>change(s.value);return s;
}
async function save(command){
  if(writing||!model||!$('error').hidden) return;
  writing=true;
  $('options').querySelectorAll('button').forEach(b=>b.disabled=true);
  try{
    const result=await request(command);
    if(!result.includes('saved=1')) throw Error('未收到保存确认');
    if(command.startsWith('home add '))draft='';
    toast('已保存，后台将在下一轮检查时应用');
  }catch(e){toast(e.message)}
  finally{writing=false;settingsSignature='';await refresh();if(tab==='settings'&&model)renderSettings(model)}
}
async function external(action){
  try{
    if(!(await request(action)).includes('opened=1'))throw Error('未收到打开确认');
  }catch(e){toast(e.message)}
}
function homeSettings(card,disabled){
  if(!homes){card.append(el('p','desc','正在读取家庭网络…'));return}
  const current=/^current=([0-9a-f]+)$/m.exec(homes)?.[1]||'';
  const keys=Array.from(homes.matchAll(/^ssid=([0-9a-f]+)$/gm),m=>m[1]);
  const decode=hex=>new TextDecoder().decode(Uint8Array.from(hex.match(/../g),b=>parseInt(b,16)));
  const saveHome=hex=>{
    if(keys.includes(hex))return toast('已在家庭列表中');
    if(current===hex&&model.d.automation==='1'&&model.d.home_off==='1')
      sheet('添加当前 Wi-Fi','已开启回家自动关闭，添加后可能立即关闭 Box。',()=>save('home add '+hex));
    else save('home add '+hex);
  };
  const here=el('button','link',current&&keys.includes(current)?'已添加':'添加当前');
  here.disabled=disabled||!current||keys.includes(current);
  here.onclick=()=>saveHome(current);
  card.append(setting('当前 Wi-Fi',current?decode(current):'未连接或无法读取名称',here));
  const input=el('input');
  input.placeholder='输入其他 Wi-Fi 名称';input.setAttribute('aria-label','家庭 Wi-Fi 名称');
  input.autocomplete='off';input.spellcheck=false;input.value=draft;input.disabled=disabled;
  input.oninput=()=>draft=input.value;
  const add=el('button','link','添加');
  add.disabled=disabled;
  add.onclick=()=>{
    const bytes=new TextEncoder().encode(input.value);
    if(!bytes.length||bytes.length>32||/[\x00-\x1f\x7f]/.test(input.value))return toast('请输入 1 至 32 字节的 Wi-Fi 名称，不能包含控制字符');
    saveHome(Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join(''));
  };
  input.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing)add.click()};
  card.append(el('div','search homeInput',input,add),el('p','small homeCount','已保存 '+keys.length+' 个 · 按完整名称匹配，仅保存在本机'));
  for(const hex of keys){
    const del=el('button','link','移除');
    del.disabled=disabled;
    del.onclick=()=>sheet('移除家庭网络','移除「'+decode(hex)+'」'+
      (hex===current&&model.d.automation==='1'&&model.d.auto_wifi==='1'?'后可能立即启动 Box。':'？'),()=>save('home remove '+hex));
    card.append(el('div','setting ssid',el('b','',decode(hex)),del));
  }
}
async function checkUpdate(button){
  button.disabled=true;button.textContent='检查中…';
  try{
    const result=Guard.parse(await request('update'));
    if(!result.latest||!(+result.code>0))throw Error('更新信息不完整');
    latest=+result.code>+model.d.version_code?'有新版本 v'+result.latest+'，请在管理器的模块列表中更新。':
      '当前已是最新版本。GitHub 发布版 v'+result.latest+'。';
    settingsSignature='';if(tab==='settings')renderSettings(model);
  }catch(e){toast(e.message)}
  finally{button.disabled=false;button.textContent='检查更新'}
}
function renderSettings({d}){
  const signature=[d.locked,d.users,d.excluded,d.network,homes,d.has_profile,d.local_resolvers,model.active,writing,$('error').hidden,
    ...Object.keys(Guard.options).map(key=>d[key])].join('|');
  if(signature===settingsSignature)return;
  settingsSignature=signature;
  const locked=d.locked==='1',auto=d.automation==='1'&&!locked;
  set('profile','所有选项仅作用于本机。自动启停仅在网络类别切换时执行。');
  const group=(iconName,title)=>el('div','card group',el('h3','',icon(iconName),title));
  const automation=group(locked?'lock':'signal','Box 启停策略'),vpn=group('vpn','系统 VPN'),compat=group('shield','兼容选项'),view=group('settings','界面与刷新');
  function toggle(key,user){
    const [name,hint]=user?['用户 '+user,'此空间中的全部应用跳过 AdGuard TCP 透明过滤和 Box 网页回送，仍按 Box 规则分流。']:Guard.options[key];
    const on=user?(d.excluded||'').split(' ').includes(user):d[key]==='1';
    const b=el('button','toggle');
    b.setAttribute('role','switch');b.setAttribute('aria-checked',String(on));b.setAttribute('aria-label',name);
    b.disabled=writing||!$('error').hidden||!model.active;
    b.onclick=()=>save((user?'user '+user:'set '+key)+' '+(on?'0':'1'));
    return setting(name,hint,b);
  }
  const sections=[automation];
  if(locked)automation.append(setting('始终手动','本机已单独锁定手动启停。',el('span','pill idle','已锁定')));
  else automation.append(toggle('automation'));
  automation.append(toggle('wifi_only'));
  if(auto){
    if(d.wifi_only!=='1')automation.append(toggle('auto_cell'));
    automation.append(toggle('auto_wifi'),toggle('home_off'));
  }
  const networks=group('wifi','家庭 Wi-Fi');
  homeSettings(networks,writing||!$('error').hidden||!model.active);
  sections.push(networks);
  const users=group('apps','用户空间豁免');
  for(const id of (d.users||'').split(' ')){
    if(/^[1-9][0-9]{0,4}$/.test(id)) users.append(toggle('user',id));
  }
  if(!d.users)users.append(el('p','desc','未检测到其他 Android 用户空间。'));
  vpn.append(toggle('vpn_default'),toggle('split_dns'));
  compat.append(toggle('box_dns'),toggle('redir_host'),toggle('sniff_web'));
  if(d.local_resolvers==='1')compat.append(setting('本机 DNS 策略','读取本机提供的解析配置。',el('span','pill idle','已配置')));
  if(d.has_profile)compat.append(toggle('profile_fix'));
  view.append(setting('状态刷新','仅在界面可见时读取设备。',select('状态刷新',[['5','5 秒'],['10','10 秒'],['30','30 秒'],['0','手动']],interval,v=>{interval=Number(v);pref('interval',v);render();schedule()})));
  view.append(setting('外观','仅影响本机 WebUI。',select('外观',[['dark','深色'],['light','浅色'],['system','跟随系统']],theme,v=>{theme=v;pref('theme',v);applyTheme()})));
  const updates=group('refresh','模块更新'),check=el('button','link','检查更新');
  check.onclick=()=>checkUpdate(check);
  const release=el('button','link','GitHub',icon('external'));
  release.onclick=()=>external('releases');
  updates.append(setting('当前版本 v'+d.version,latest||'通过 KernelSU 或 SukiSU 的模块列表安装更新。',check),
    setting('发布记录','查看版本说明和安装包。',release));
  $('options').replaceChildren(...sections,vpn,users,compat,view,updates);
}
function render(){
  if(!model)return;
  for(const id of ['overview','rules','settings','logs']) $(id).hidden=tab!==id;
  set('version','v'+model.d.version+' · '+(interval?'每 '+interval+' 秒刷新':'手动刷新'));
  if(tab==='overview'){
    renderOverview(model,choice);
    $('dashboard').disabled=!model.d.controller;
    $('dashboard').replaceChildren(model.d.controller?'Box WebUI':'Box 面板未就绪',icon('external'));
  }
  if(tab==='rules')renderRules(model,ruleFilter);
  if(tab==='logs')renderLogs();
  if(tab==='settings'&&!writing)renderSettings(model);
}
function schedule(){
  clearTimeout(timer);
  if(interval&&!document.hidden&&!(tab==='logs'&&paused)&&window.ksu)timer=setTimeout(refresh,interval*1000);
}
async function refresh(){
  clearTimeout(timer);
  if(updating){again=true;return}
  updating=true;
  $('refresh').classList.add('busy');
  try{
    const data=Guard.parse(await request('status'));
    model=Guard.snapshot(data);
    if(tab==='settings'){
      const list=await request('homes');
      if(!list.includes('complete=1'))throw Error('未能读取家庭网络');
      if(tab==='settings')homes=list;
    }
    if(tab==='logs'&&!paused) logs=Guard.parse(await request('events')).events;
    $('error').hidden=true;
    set('timestamp',data.time);
    if(tab!=='settings'||!$('options').contains(document.activeElement))render();
  }catch(e){
    $('error').hidden=false;
    set('error',e.message+(model?'。保留上次读取结果，当前数据可能已过期。':''));
    set('timestamp',model?'已过期':'未连接');
    if(tab==='settings'&&model)renderSettings(model);
  }finally{
    $('waiting').hidden=true;updating=false;$('refresh').classList.remove('busy');
    if(again){again=false;refresh()}else schedule();
  }
}
document.querySelectorAll('[data-icon]').forEach(e=>e.append(icon(e.dataset.icon)));
document.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>go(b.dataset.go));
document.querySelectorAll('[data-route]').forEach(b=>b.onclick=()=>{
  choice=b.dataset.route;
  renderMap(Guard.topology(model,choice),choice);
});
$('refresh').onclick=()=>{if(tab==='logs')paused=false;refresh()};
$('pause').onclick=()=>{paused=!paused;renderLogs();if(!paused)refresh();else schedule()};
$('query').oninput=renderLogs;
$('copy').onclick=copy;
$('dashboard').onclick=()=>external('open-box');
$('close').onclick=()=>$('sheet').close();
$('sheet').addEventListener('click',e=>{
  const r=$('sheet').getBoundingClientRect();
  if(e.target===$('sheet')&&(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom))$('sheet').close();
});
new ResizeObserver(()=>{if(model&&tab==='overview')drawMap(Guard.topology(model,choice))}).observe($('map'));
document.addEventListener('visibilitychange',()=>{if(document.hidden)clearTimeout(timer);else if(!paused||tab!=='logs')refresh()});
refresh();
