'use strict';
// Convert only whitelisted fields from the local collector into a view model.
// A configured rule, a running process and a passing probe are distinct facts.
const Guard = (() => {
  const links = {home:'家庭 Wi-Fi', wifi:'Wi-Fi', cellular:'移动数据', ethernet:'有线网络'};
  const areas = {system:'后台服务',box:'Box',routing:'网络路由',filter:'AdGuard',vpn:'系统 VPN',settings:'策略设置'};
  const options = {
    automation:['允许自动启停','开启后可独立选择各网络类别的动作。关闭后仅手动控制 Box。'],
    wifi_only:['忽略移动数据','仅使用 Wi-Fi 或有线出口。仍可按 Wi-Fi 类别设置自动动作。'],
    box_dns:['Box DNS 标记','Box 隧道运行时，将核心和管理进程的 DNS 查询交给 Box 处理。'],
    redir_host:['真实地址解析','将 Box DNS 模式设为 redir-host，停用虚拟地址缓存。'],
    sniff_web:['网页协议识别','让 Box 识别 HTTP、TLS 和 QUIC 流量，保留原目标地址。'],
    auto_cell:['移动数据自动开启','切换到移动数据时开启 Box。'],
    auto_wifi:['其他 Wi-Fi 自动开启','切换至非家庭 Wi-Fi 时开启 Box。'],
    home_off:['回家自动关闭','切换至家庭 Wi-Fi 时关闭 Box。'],
    vpn_default:['允许 VPN 接管默认路由','仅在 VPN 提供默认路由时生效。关闭后优先保留局域网和组网专用路由。'],
    split_dns:['VPN 分域解析','用 VPN 提供的 DNS 解析组网域名，其他域名保持原有策略。'],
    profile_fix:['Box 配置权限修复','更新本机指定的配置文件后，自动校正文件所有者和安全标签。']
  };
  const eventText = {
    started:'主进程已启动', stopped:'主进程已停止',worker:'启动后台任务',home:'已更新家庭 Wi-Fi',
    prepared:'Box 出口配置已同步',link:'已更新底层网络', ready:'路由检查完成',routes:'已更新 VPN 路由',
    retry:'出口配置同步失败，正在重试',vpn_retry:'VPN 路由同步失败，正在重试',dns_retry:'DNS 规则部署失败，正在重试',
    filter_retry:'过滤回流规则部署失败，正在重试',action_failed:'Box 自动切换失败',
    bridge_start:'过滤桥进程已启动',linked:'已接入 AdGuard 过滤端口',bypass:'过滤桥暂不可用，正在旁路',
    up:'已自动开启 Box',down:'已自动关闭 Box',running:'Box 核心已上线'
  };
  function parse(raw) {
    const data=Object.create(null);
    data.events=[]; data.tunnels=[];data.vpns=[];
    for (const row of raw.trim().split(/\r?\n/)) {
      const m=/^([a-z0-9_]+)=(.*)$/.exec(row);
      if (!m) continue;
      const [,key,val]=m;
      if (key==='ev') {
        const [time,level,area,code,arg]=val.split('|');
        if (!/^[0-9: -]+$/.test(time) || !areas[area]) continue;
        let title=eventText[code] || code, detail=links[arg] || arg || '';
        if (code==='idle') title=area==='box'?'Box 核心已停止':'AdGuard 未接管流量';
        if (code==='routes') detail=arg+' 条';
        if (code==='linked') detail='端口 '+arg;
        if (code==='worker') detail=arg==='vpn-coexist.sh'?'VPN 与路由':'过滤桥';
        if (area==='settings' && code==='home') detail=({add:'添加网络',remove:'移除网络'})[arg]||'';
        if (area==='settings' && code==='user_bypass'){title='用户空间豁免';detail=arg==='1'?'已开启':'已关闭'}
        if (area==='settings' && options[code]) { title=options[code][0]; detail=arg==='1'?'已开启':'已关闭'; }
        data.events.unshift({time,level,area,title,detail});
      } else if (key==='tunnel') data.tunnels.push(val);
      else if (key==='vpn_app') data.vpns.push(val);
      else data[key]=val;
    }
    if (data.complete!=='1') throw Error('设备返回的数据不完整');
    return data;
  }
  function metrics(line,fields) {
    const values=(line||'').split(',').map(Number);
    return Object.fromEntries(fields.split(' ').map((k,i)=>[k,values[i]||0]));
  }
  function snapshot(d) {
    if (d.schema!=='3' || !d.fw4 || !d.route4) throw Error('模块版本或状态格式不匹配');
    const fw=af=>metrics(d['fw'+af],'seen hook redirect port tun core udp clone vpn bridge hits guard bypass dns queries');
    const route=af=>metrics(d['route'+af],'seen tun vpn protect dns direct');
    const f=fw(4),g=fw(6),r=route(4),s=route(6),a=!!(d.listener && f.port && f.hook && !f.bypass);
    const b=!!(d.box && d.tun_up && (r.tun || s.tun)), v=d.tunnels.length>0;
    const both=a&&b, inRule=d.mode==='rule', live=d.live_ready==='1';
    const chained=!!(both && d.bridge && d.provider && f.bridge && d.override && inRule && live);
    const net=links[d.network] || (d.link?'物理网络':'未连接');
    const rows=[];
    const check=(group,name,required,ok,detail)=>rows.push({group,name,status:!required?'idle':ok?'ok':'issue',detail});
    const active=!d.disabled;
    const pid=x=>x?'PID '+x:'未检测到运行进程';
    check('system','主进程',true,active&&d.supervisor,d.disabled?'模块已标记停用或移除。':pid(d.supervisor)+' · '+(d.init==='running'?'Android init 托管':'KernelSU 服务启动'));
    check('system','路由监控',active,d.worker,pid(d.worker)+' · 跟踪物理网卡与系统 VPN。');
    check('system','过滤监控',active,d.watcher,pid(d.watcher)+' · 检查过滤端口和应用策略。');
    check('system','本地过滤桥',active&&d.installed_ag,d.bridge&&f.guard>=2,'127.0.0.1:39100 · '+(d.bridge?'正在监听':'未监听')+'，检测到 '+f.guard+' 条回环访问限制。');
    check('routing','物理出口',active&&d.link,d.link===d.bound&&!d.pending,'系统网卡 '+(d.link||'未连接')+'，模块记录 '+(d.bound||'无')+'。'+(d.pending?'配置待重新加载。':''));
    check('box','配置覆写',active,d.installed_box&&d.override&&!d.pending&&(!d.link||d.link===d.cfg_if),'配置中的出口为 '+(d.cfg_if||'自动选择')+'。'+(d.override?'已载入链路规则。':'未找到链路规则。'));
    check('box','核心与控制接口',active&&(d.box||r.tun||s.tun),b&&d.mode&&(!d.link||d.live_if===d.link),pid(d.box)+' · '+(d.mode||'未读取到运行模式')+' · 实际绑定 '+(d.live_if||'无')+'。');
    check('box','订阅直连',active&&+d.direct_subs>0,d.override&&(!d.link||d.cfg_if===d.link), (d.direct_subs||0)+' 个显式直连的订阅使用独立出口。这里检查配置，不主动下载。');
    const region=/^[A-Z]{2}$/.test(d.dns_region||'')?' · 未匹配域名优先使用 '+d.dns_region+' 区域的解析结果，其他结果交给备用解析。':'';
    check('box','DNS 配置',active&&d.installed_box&&(d.redir_host==='1'||d.box_dns==='1'||region),d.dns_on&&(d.redir_host!=='1'||d.dns_mode==='redir-host'),(d.dns_mode||'沿用 Box 配置')+' · '+(d.dns_addr||'未指定监听地址')+region);
    check('filter','透明代理监听',active&&(f.redirect||d.port||d.listener||!d.installed_ag),a,!d.installed_ag?'未找到 AdGuard。':a?'已核对 AdGuard 进程和重定向端口 '+d.port+'。':'未检测到可用的透明过滤端口。');
    check('filter','过滤桥回送',both,chained,'桥接端口 39100 → '+(d.port||'待命')+' · 当前重定向规则命中 '+f.hits+' 次。'+(d.mode&&d.mode!=='rule'?' Box 当前未使用规则模式。':''));
    check('filter','应用过滤例外',both,d.live_apps===d.apps&&d.live_exceptions===d.exceptions&&!!d.apps,'排除规则 '+(d.live_apps||'—')+' / '+(d.apps||0)+'，细项例外 '+(d.live_exceptions||'—')+' / '+(d.exceptions||0)+'。前者为运行中条数，后者为配置条数。');
    check('filter','失效旁路',!!(f.bypass||g.bypass),false,'过滤端口不可用时临时跳过拦截，避免连接被送往失效端口。');
    const selected=(d.excluded||'').split(' ').filter(Boolean);
    const total=selected.length;
    const userOK=f.clone===total&&(!g.redirect||g.clone===total)&&+d.user_providers===total;
    check('filter','用户空间豁免',a&&(total||!userOK),userOK,
      (total?'已选择用户 '+selected.join('、')+'。':'未选择其他用户。')+
      'IPv4 '+f.clone+' 条，IPv6 '+g.clone+' 条，Box 规则文件 '+(d.user_providers||0)+' 条。');
    for (const [family,fire,rt] of [[4,f,r],[6,g,s]]) {
      const grp='ip'+family;
      check(grp,'路由与防火墙读取',active,fire.seen&&rt.seen,'通过 ip rule 和 iptables-save 核对 IPv'+family+' 内核规则。');
      check(grp,'Box 隧道',!!d.box,b&&rt.tun,'网卡 '+(d.tun||'—')+' · 路由表 2022 · 优先级 9002 或 9003。');
      check(grp,'DNS 标记与路由',!!((rt.tun&&d.box_dns==='1')||rt.dns||fire.dns),rt.tun&&rt.dns&&fire.dns,'NCG_BOX_DNS · 优先级 8990 · 核心和管理器 DNS 标记累计 '+fire.queries+' 次。');
      check(grp,'保留应用身份',both&&rt.tun&&(family===4||fire.hook||fire.redirect),fire.tun&&fire.core,'检查 TUN 的 TCP 豁免以及 Box 核心进程豁免。'+(fire.udp?'已检测到 UDP 传输豁免。':''));
      check(grp,'防止过滤回流',!!((both&&rt.tun)||rt.direct),!!(both&&rt.direct),'优先级 8991 · AdGuard 的独立连接交还 Android，本地过滤回送仍走回环。');
    }
    const installed=r.vpn+s.vpn+r.protect+s.protect;
    const expected=+d.vpn_expected||0;
    check('vpn','隧道路由',v||expected||installed,installed===expected&&(!v||!b||r.vpn+s.vpn>0),'检测到 '+installed+' / '+expected+' 条路由。'+(v?'当前接口 '+d.tunnels.join('、')+'。':'未检测到已连接的系统 VPN。'));
    check('vpn','控制连接保护',+d.vpn_protected>0&&b,r.protect+s.protect>0,'已准备或已连接的 VPN 所有者 '+(d.vpn_protected||0)+' 个，按受保护套接字标记分流。');
    check('vpn','VPN 过滤豁免',a&&(v||+d.vpn_protected>0),f.vpn>0&&(!g.redirect||g.vpn>0),'检测到 IPv4 '+f.vpn+' 条，IPv6 '+g.vpn+' 条。');
    check('vpn','分域解析',v&&b&&d.split_dns==='1'&&+d.vpn_dns>0,d.override&&!d.pending,'组网 DNS 规则 '+(d.vpn_dns||0)+' 条。仅处理已提供的组网域名。');
    const counts={ok:0,issue:0,idle:0};
    rows.forEach(row=>counts[row.status]++);
    return {d,rows,counts,f,g,r,s,a,b,v,both,chained,net,active,profile:d.automation==='1'&&!d.locked?'按网络切换':'手动启停'};
  }
  function topology(m,choice) {
    const {d,a,b,v,chained,net,f,r,s}=m;
    const path=['source'];
    const tunnel=choice==='vpn',box=!tunnel&&b&&choice!=='direct',filter=choice!=='plain'&&a;
    let note;
    if (tunnel) {
      if (v) {
        path.push('vpn','system');
        note='显示由 Android 分配给 VPN 的路由。是否接管公网由隧道提供的路由与设备策略决定。';
      } else note='当前没有已连接的系统 VPN。已准备的 VPN 控制连接仍可单独受保护。';
    } else if (box) {
      path.push('box');
      if (filter&&chained) path.push('ag');
      path.push('out');
      note=filter&&chained?'Box 先按原应用分流，AdGuard 过滤后回到 Box 选定的出口。':filter?'当前未验证过滤回送，请检查规则和 Box 模式。':'按 Box 策略出网，不经过网页过滤桥。';
    } else {
      if (filter) path.push('ag');
      path.push('system');
      note=filter?'AdGuard 过滤后由系统出网。'+(b?'该路径适用于 Box 排除的应用。':'Box 当前未接管。'):'由系统直接出网，不经过 Box 和 AdGuard 网页过滤。';
      if (filter&&b&&!(r.direct||s.direct)) note='回流保护尚未就绪，实际出口可能与预期不一致。';
    }
    if (path.length>1 && d.link) path.push('net');
    if (!d.link) note='未检测到物理出口，当前无法确认公网路径。';
    if (!m.active) note='模块已停用。图中仅展示当前可读取的网络组件。';
    const nodes={
      source:['apps',tunnel?'组网流量':'应用流量',tunnel?'系统分配':'TCP 80 / 443','展示依据当前规则推算的路径，具体应用还受白名单、过滤范围和目标域名影响。',true],
      box:['box','Box 分流',b?(d.mode==='rule'?'规则模式':d.mode||'TUN'):d.box?'检查隧道':'已关闭',b?'原应用通过 '+d.tun+' 进入路由表 2022。管理接口仅监听本机。':'未检测到 Box 接管的 TUN 路由。',b,!!d.box&&!b],
      vpn:['lock','系统 VPN',v?d.tunnels.join(' · '):'未连接',v?(d.vpns.join('、')||'已连接')+' · '+d.tunnels.join('、'):'尚未连接 VPN。准备中的所有者数量为 '+(d.vpn_protected||0)+'。',v],
      ag:['shield','AdGuard',a?'过滤中':f.bypass?'临时旁路':'未接管',a?'本地过滤端口 '+d.port+'。排除规则 '+d.apps+' 条，过滤细项例外 '+d.exceptions+' 条。':'透明代理尚未就绪，查看规则页了解详情。',a,!!f.bypass],
      out:['route','Box 出口',b?(d.live_if||'自动选择'):'待命','出口由 Box 的实际规则决定，可直连或经过代理节点。网页回送规则累计命中 '+f.hits+' 次。',b],
      system:['branch','系统路由',d.link?'可用':'无出口','由 Android 选择物理网络。家庭 Wi-Fi 上的后续路由不在本机检查范围内。',!!d.link],
      net:[d.network==='cellular'?'signal':d.network==='ethernet'?'branch':'wifi',net,d.link||'等待网络','当前物理接口 '+(d.link||'无')+'。拓扑反映路由状态，不代表外部服务一定可访问。',!!d.link]
    };
    return {path,note,nodes};
  }
  return {parse,snapshot,topology,areas,options};
})();
