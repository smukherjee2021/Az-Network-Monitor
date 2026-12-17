(async()=>{
const $=s=>document.querySelector(s),NS='http://www.w3.org/2000/svg';
const esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
// Demo sign-in. The tenant profile decides which sample dataset (Azure Firewall or Palo Alto) is loaded.
let SAVED=null;try{SAVED=JSON.parse(sessionStorage.getItem('nm'))}catch(e){}
if(!SAVED){await new Promise(res=>{$('#signin').onclick=()=>{SAVED={role:$('#lRole').value,fw:$('#lFw').value};try{sessionStorage.setItem('nm',JSON.stringify(SAVED))}catch(e){}res()}})}
$('#login').classList.add('hide');
const MODE=SAVED.fw;const HASH0=location.hash;
// Mock backend: each file in data/<tenant>/ stands in for a REST endpoint (GET /api/tenant, /api/resources, ...).
const J=n=>fetch('data/'+MODE+'/'+n+'.json?v=20261218a').then(r=>r.json());
const [T,RS,SEC,RT,DNS,FL,ISS,ST,SI,REC]=await Promise.all(['tenant','resources','security','routes','dns','flows','issues','standards','siem','records'].map(J));
const RECBY={};REC.forEach(r=>RECBY[r.res]=r);
const RSC={up:'#3ddc97',warn:'#ffb020',down:'#ff4d6d'};
const VN={},SN={},EP={},FW={},NSG={},SITE={},LINK={};
T.vnets.forEach(v=>VN[v.id]=v);T.subnets.forEach(s=>SN[s.name]=s);
RS.forEach(r=>{const s=SN[r.subnet];EP[r.id]={...r,kind:'azure',vnet:s.vnet,node:r.node||VN[s.vnet].node}});
T.sites.forEach(s=>{SITE[s.id]=s;s.hosts.forEach(h=>EP[h.id]={...h,kind:'onprem',site:s.id})});
EP.internet={id:'internet',name:'Internet',ip:'52.1.1.1',kind:'internet',node:'internet',asgs:[]};
T.links.forEach(l=>LINK[l.id]=l);SEC.nsgs.forEach(n=>NSG[n.id]=n);SEC.fws.forEach(f=>FW[f.id]=f);
const LARGE0=T.vnets.length>12;
const FWV=SEC.fws[0],FWT=FWV.vendor==='Azure Firewall'?'Azure Firewall':'Palo Alto VM-Series';

// ---------- address, NSG, route and firewall logic ----------
const ip2n=ip=>ip.split('.').reduce((a,b)=>a*256+ +b,0);
const inC=(ip,c)=>{if(c==='*')return true;const[b,m='32']=c.split('/'),bits=+m;if(bits===0)return true;const sz=2**(32-bits),lo=Math.floor(ip2n(b)/sz)*sz,n=ip2n(ip);return n>=lo&&n<lo+sz};
const plen=p=>+(p.split('/')[1]||32);
const addrM=(sp,ep)=>sp.split(',').some(x=>{x=x.trim();if(x==='*')return true;if(x==='VirtualNetwork')return ep.kind!=='internet';if(x==='Internet')return ep.kind==='internet';if(x.startsWith('asg-'))return (ep.asgs||[]).includes(x);if(x==='AzureLoadBalancer')return false;return inC(ep.ip,x)});
const portM=(sp,p)=>sp==='*'||sp.split(',').some(x=>{const[a,b]=x.split('-');return b?p>=+a&&p<=+b:+a===p});
const protoM=(sp,tp)=>sp==='*'||sp.toLowerCase()===tp.toLowerCase();
const DIN=[{p:65000,n:'AllowVnetInBound',src:'VirtualNetwork',dst:'VirtualNetwork',port:'*',proto:'*',act:'Allow'},{p:65001,n:'AllowAzureLoadBalancerInBound',src:'AzureLoadBalancer',dst:'*',port:'*',proto:'*',act:'Allow'},{p:65500,n:'DenyAllInBound',src:'*',dst:'*',port:'*',proto:'*',act:'Deny'}];
const DOUT=[{p:65000,n:'AllowVnetOutBound',src:'VirtualNetwork',dst:'VirtualNetwork',port:'*',proto:'*',act:'Allow'},{p:65001,n:'AllowInternetOutBound',src:'*',dst:'Internet',port:'*',proto:'*',act:'Allow'},{p:65500,n:'DenyAllOutBound',src:'*',dst:'*',port:'*',proto:'*',act:'Deny'}];
const mt=(r,src,dst,port,tp)=>addrM(r.src,src)&&addrM(r.dst,dst)&&protoM(r.proto,tp)&&(tp==='ICMP'?r.port==='*':portM(r.port,port));
const nsgEval=(id,dir,src,dst,port,tp)=>[...(NSG[id]?NSG[id].rules.filter(r=>r.dir===dir).sort((a,b)=>a.p-b.p):[]),...(dir==='in'?DIN:DOUT)].find(r=>mt(r,src,dst,port,tp));
const fwEval=(f,src,dst,port,tp)=>{for(const r of f.rules.slice().sort((a,b)=>KORD[a.kind]-KORD[b.kind])){if(r.kind==='DNAT'&&src.kind!=='internet')continue;if(r.kind==='Application'){if(dst.kind==='internet'&&dst.fqdn&&(port===80||port===443)&&addrM(r.src,src)&&portM(r.port,port)&&fqM(r.fqdn,dst.fqdn))return r;continue}if(mt(r,src,dst,port,tp))return r}return null};
function effRoutes(sn){const s=SN[sn],v=VN[s.vnet],o=[];
 o.push({src:'System',prefix:v.cidr,nh:'VnetLocal',nhName:'Virtual network'});
 const ivn=VN['vnet-ingress'];
 if(v.role==='spoke'){o.push({src:'System',prefix:VN['vnet-hub'].cidr,nh:'VNetPeering',nhName:'vnet-hub-eus2'});if(ivn&&(ivn.peers||[]).includes(v.id))o.push({src:'System',prefix:ivn.cidr,nh:'VNetPeering',nhName:ivn.name})}
 else if(v.role==='ingress'){o.push({src:'System',prefix:VN['vnet-hub'].cidr,nh:'VNetPeering',nhName:'vnet-hub-eus2'});(v.peers||[]).forEach(id=>o.push({src:'System',prefix:VN[id].cidr,nh:'VNetPeering',nhName:VN[id].name}))}
 else T.vnets.filter(x=>x.role!=='hub').forEach(x=>o.push({src:'System',prefix:x.cidr,nh:'VNetPeering',nhName:x.name}));
 o.push({src:'System',prefix:'0.0.0.0/0',nh:'Internet',nhName:'Internet'});
 if(v.role!=='ingress'&&!(v.peer&&v.peer.useRemoteGateways===false))RT.hybridAdv.forEach(a=>o.push({src:a.type,prefix:a.prefix,nh:a.nh,nhName:a.nhName,nhIp:a.nhIp,via:a.via}));
 (RT.tables[s.rt]||[]).forEach(r=>o.push({src:'UDR',...r}));
 const rk={UDR:3,Static:2,BGP:2,System:1};o.forEach(r=>{r.active=!o.some(x=>x!==r&&x.prefix===r.prefix&&rk[x.src]>rk[r.src])});return o}

// ---------- model enrichment: Azure evaluation features ----------
// Rule kinds and collections (Azure Firewall: DNAT, then Network, then Application; Palo Alto: NAT then Security policy)
SEC.fws.forEach(f=>{f.rules.forEach(r=>{if(!r.kind&&r.src.trim()==='*'&&r.dst.trim()==='*'&&r.act==='Deny')r.kind='Default';if(!r.kind)r.kind=/(^|,)\s*Internet\s*($|,)/.test(r.src)?'DNAT':'Network';if(!r.coll)r.coll=r.kind==='Default'?'default':r.kind==='DNAT'?'dnat-inbound':r.act==='Deny'?'net-deny':'net-allow'});
 if(!f.rules.some(r=>r.kind==='Application'))f.rules.push(
  {n:'app-allow-microsoft',kind:'Application',coll:'app-platform',src:'10.0.0.0/8',dst:'Internet',fqdn:'*.microsoft.com,mcr.microsoft.com,*.azure.com,*.windowsupdate.com',port:'80,443',proto:'TCP',act:'Allow'},
  {n:'app-allow-github',kind:'Application',coll:'app-dev',src:'10.0.0.0/8',dst:'Internet',fqdn:'github.com,*.githubusercontent.com',port:'443',proto:'TCP',act:'Allow'})});
// Internet destinations with FQDNs so application rules can be evaluated
[['inet-mcr','mcr.microsoft.com','20.61.99.10'],['inet-github','github.com','140.82.112.3'],['inet-paste','paste.example.net','198.51.100.77']].forEach(([id,fq,ip])=>EP[id]={id,name:fq,fqdn:fq,ip,kind:'internet',node:'internet',asgs:[]});
// Azure Virtual Network Manager security admin rules (evaluated before NSGs)
const NG={nonprod:new Set(T.vnets.filter(v=>/nonprod|sandbox/i.test((T.subs.find(s=>s.id===v.sub)||{}).name||'')).map(v=>v.id)),spokes:new Set(T.vnets.filter(v=>v.role==='spoke').map(v=>v.id))};
SEC.avnm=SEC.avnm||[{p:10,n:'deny-mgmt-ports-from-internet',grp:'nonprod',dir:'in',src:'Internet',dst:'*',port:'22,3389',proto:'TCP',act:'Deny'},
 {p:20,n:'always-allow-dc-services',grp:'spokes',dir:'out',src:'*',dst:'10.20.0.4',port:'53,88,389',proto:'*',act:'AlwaysAllow'}];
const avnmEval=(vnet,dir,src,dst,port,tp)=>SEC.avnm.filter(r=>r.dir===dir&&NG[r.grp]&&NG[r.grp].has(vnet)).sort((a,b)=>a.p-b.p).find(r=>mt(r,src,dst,port,tp));
// NIC-level NSG on jump hosts (evaluated with the subnet NSG: inbound subnet then NIC, outbound NIC then subnet)
if(!NSG['nsg-nic-jump']){const n={id:'nsg-nic-jump',nic:1,rules:[{p:100,dir:'in',n:'allow-admin-from-onprem',src:'10.20.0.0/16,10.30.0.0/16',dst:'*',port:'22,3389',proto:'TCP',act:'Allow'},{p:200,dir:'in',n:'deny-admin-other',src:'*',dst:'*',port:'22,3389',proto:'TCP',act:'Deny'}]};SEC.nsgs.push(n);NSG[n.id]=n}
RS.forEach(r=>{if(/^(jump|vm-jump)/.test(r.name)||/jump host/.test(r.name)){r.nicNsg='nsg-nic-jump';if(EP[r.id])EP[r.id].nicNsg='nsg-nic-jump'}});
// VNet peering settings; one large-tenant spoke is planted without "use remote gateways"
T.vnets.forEach(v=>{if(v.role==='spoke'&&!v.peer)v.peer={useRemoteGateways:true,allowForwarded:true}});
if(LARGE0){const op=new Set(T.sites.flatMap(s=>s.hosts.map(h=>h.id))),cnt={};RS.forEach(r=>{const n=[...r.o,...r.i].filter(f=>op.has(f.peer)).length;if(n){const v=SN[r.subnet].vnet;cnt[v]=(cnt[v]||0)+n}});const pk=Object.entries(cnt).filter(([v,n])=>VN[v].role==='spoke'&&!NG.nonprod.has(v)&&n<=3).sort((a,b)=>a[1]-b[1]||(a[0]<b[0]?-1:1))[0];if(pk)VN[pk[0]].peer.useRemoteGateways=false}
const fqM=(list,fq)=>list.split(',').some(x=>{x=x.trim().toLowerCase();fq=fq.toLowerCase();return x.startsWith('*.')?fq.endsWith(x.slice(1)):x===fq});
const KORD={DNAT:0,Network:1,Application:2,Default:3};
const PAN=FWV.vendor!=='Azure Firewall';
const kindName=k=>PAN?{DNAT:'NAT policy',Network:'Security policy',Application:'Security policy (App-ID)',Default:'Default policy'}[k]:{DNAT:'DNAT rule',Network:'Network rule',Application:'Application rule',Default:'Default deny rule'}[k];
// ---------- ingress: Traffic Manager, Front Door and an Application Gateway VNet in the Connectivity subscription ----------
const ING=(()=>{const conn=(T.vnets.find(v=>v.role==='hub')||{}).sub,vnOf=r=>SN[r.subnet].vnet;
 const b1=LARGE0?(RS.find(r=>r.id==='app-web-ret1-01')||RS.find(r=>r.type==='App Service')):RS.find(r=>r.id==='aks-prod-nodes');
 const b2=LARGE0?(RS.find(r=>r.type==='App Service'&&/Digital/.test((T.subs.find(s=>s.id===VN[vnOf(r)].sub)||{}).name||''))||RS.find(r=>r.type==='App Service'&&vnOf(r)!==vnOf(b1))):RS.find(r=>r.id==='vm-dev-web');
 if(!b1||!b2)return null;
 const v={id:'vnet-ingress',name:'vnet-ingress-eus2',sub:conn,rg:'rg-ingress-eus2',cidr:'10.9.0.0/24',role:'ingress',node:'ing',dns:'Azure-provided (168.63.129.16)',peers:[vnOf(b2)]};T.vnets.push(v);VN[v.id]=v;
 const sn={name:'snet-agw-ingress',vnet:v.id,cidr:'10.9.0.0/26',nsg:null,rt:'rt-agw-ingress'};T.subnets.push(sn);SN[sn.name]=sn;
 RT.tables['rt-agw-ingress']=[{prefix:VN[vnOf(b1)].cidr,nh:'VirtualAppliance',nhIp:FWV.ip,nhName:FWV.name}];
 const rt2=SN[b2.subnet].rt;if(rt2&&RT.tables[rt2])RT.tables[rt2].push({prefix:'10.9.0.0/24',nh:'VirtualAppliance',nhIp:FWV.ip,nhName:FWV.name,note:'inspect-ingress'});
 const mk=(id,ip,waf,b,host)=>{const r={id,name:id,type:'Application Gateway',ip,subnet:sn.name,asgs:[],i:[],o:[],public:true,waf,backend:b.id,host};RS.push(r);EP[id]={...r,kind:'azure',vnet:v.id,node:'ing'};return r};
 const a1=mk('agw-ingress-web','10.9.0.10','Prevention',b1,'www.contoso.com'),a2=mk('agw-ingress-api','10.9.0.11','Detection',b2,'api.contoso.com');
 [[b1,a1],[b2,a2]].forEach(([b,a])=>{EP[b.id].ingress={agw:a.id,host:a.host};b.i.push({peer:'internet',port:443,tp:'TCP',k:'HTTPS',mbps:LARGE0?180:90})});
 [b1,b2].forEach(b=>{const n=NSG[SN[b.subnet].nsg];if(n&&!n.rules.some(r=>r.n==='allow-agw-ingress'))n.rules.push({p:110,dir:'in',n:'allow-agw-ingress',src:'10.9.0.0/26',dst:'*',port:'443',proto:'TCP',act:'Allow'})});
 FWV.rules.unshift({n:'allow-agw-to-web',kind:'Network',coll:'net-allow-ingress',src:'10.9.0.0/26',dst:b1.ip,port:'443,80',proto:'TCP',act:'Allow'});
 EP.afd={id:'afd',name:'afd-contoso (Front Door Premium)',kind:'edge',node:'afd',ip:'anycast',asgs:[]};EP.tm={id:'tm',name:'tm-contoso (Traffic Manager)',kind:'edge',node:'tm',ip:'DNS',asgs:[]};
 return{v,sn,a1,a2,b1,b2}})();
const lookup=(sn,ip)=>effRoutes(sn).filter(r=>r.active&&inC(ip,r.prefix)).sort((a,b)=>plen(b.prefix)-plen(a.prefix))[0];

function trace(srcId,dstId,port,tp){
 const src=EP[srcId],dst=EP[dstId],H=[],P=[src.node],warns=[];let block=-1,fwUsed=null;
 const add=(kind,title,detail,res,node)=>{H.push({kind,title,detail,res,node});if(res==='deny'&&block<0)block=H.length-1};
 const dstNsgIn=()=>{if(dst.kind!=='azure'){add('dest',dst.kind==='onprem'?`On-prem host ${dst.name}`:'Internet destination',dst.kind==='onprem'?'Reached. The on-premises firewall is not monitored here.':'Reached','allow',dst.node);return}
  const sn=SN[dst.subnet],vp=VN[sn.vnet].peer;
  if(src.kind==='onprem'&&vp&&vp.useRemoteGateways===false){add('peer','Spoke prefix not advertised to on-premises',`Peering of ${VN[sn.vnet].name} to the hub does not use the hub gateway, so ${VN[sn.vnet].cidr} is not advertised over ${LINK[SITE[src.site].link].kind}. Return traffic has no route.`,'deny',dst.node);return}
  const av=avnmEval(sn.vnet,'in',src,dst,port,tp);
  if(av){add('avnm',`AVNM security admin rule (${av.grp})`,`${av.act} by "${av.n}" (priority ${av.p}). Evaluated before NSGs${av.act==='AlwaysAllow'?'; NSGs are skipped':''}.`,av.act==='Deny'?'deny':'allow',dst.node);if(av.act!=='Allow')return}
  if(!sn.nsg)add('nsg',`No NSG on ${sn.name}`,'Subnet has no network security group','info',dst.node);
  else{const r=nsgEval(sn.nsg,'in',src,dst,port,tp);add('nsg',`NSG ${sn.nsg} inbound (${sn.name})`,`${r.act} by rule ${r.n} (priority ${r.p})`,r.act==='Allow'?'allow':'deny',dst.node)}
  if(block<0&&dst.nicNsg){const r=nsgEval(dst.nicNsg,'in',src,dst,port,tp);add('nic',`NIC NSG ${dst.nicNsg} inbound (${dst.name})`,`${r.act} by rule ${r.n} (priority ${r.p}). Both the subnet and the NIC NSG must allow inbound traffic.`,r.act==='Allow'?'allow':'deny',dst.node)}};
 const gwStep=()=>{const s=SITE[dst.site],l=LINK[s.link];add('link',`${l.kind}: ${l.name}`,l.st==='Healthy'?'Link healthy':`${l.st}. ${l.what}`,l.st==='Down'?'deny':l.st==='Healthy'?'allow':'warn',s.link);P.push(s.gw,s.link,dst.node);dstNsgIn()};
 const forward=()=>{if(block>=0)return;
  if(dst.kind==='azure'){P.push(dst.node);dstNsgIn()}else if(dst.kind==='onprem')gwStep();else{add('egress','Internet egress','Allowed to the Internet','allow','internet');P.push('internet')}};

 const ingressPath=()=>{const a=EP[dst.ingress.agw],g=RS.find(r=>r.id===a.id),host=dst.ingress.host;
  add('dns','Traffic Manager (DNS only)',`${host} resolves through tm-contoso (priority routing) to the Front Door endpoint. No traffic passes through Traffic Manager.`,'info','tm');
  P.push('afd');add('edge','Front Door Premium with WAF',`Edge WAF policy in Prevention mode. The origin group sends ${host} to ${a.name} on its public listener.`,'allow','afd');
  P.push('ing');add('waf',`Application Gateway ${a.name} (WAF_v2)`,g.waf==='Prevention'?'WAF policy in Prevention mode: OWASP rules block attacks.':'WAF policy in Detection mode: attacks are logged but not blocked.',g.waf==='Prevention'?'allow':'warn','ing');
  const sn=SN[a.subnet],rt=lookup(sn.name,dst.ip);let viaFw=false;
  if(rt&&rt.nh==='VirtualAppliance'){viaFw=true;add('route',`Route from ${sn.name}`,`UDR ${rt.prefix} → VirtualAppliance (${rt.nhName}). Design: Application Gateway in front of the firewall.`,'allow','ing');fwUsed=FWV;P.push('fw');const r=fwEval(FWV,a,dst,port,tp);add('fw',`${FWV.vendor} ${FWV.name}`,fwDetail(r),r&&r.act==='Allow'?'allow':'deny','fw')}
  else if(rt)add('route',`Route from ${sn.name}`,`${rt.src} ${rt.prefix} → ${rt.nh} (${rt.nhName||''}). Design: Application Gateway in parallel with the firewall. Only the WAF inspects this traffic.`,'allow','ing');
  else add('route','No route',`No effective route from ${sn.name} to ${dst.ip}`,'deny','ing');
  if(block>=0)return;P.push(dst.node);
  const dsn=SN[dst.subnet];if(dsn.nsg){const r=nsgEval(dsn.nsg,'in',a,dst,port,tp);add('nsg',`NSG ${dsn.nsg} inbound (${dsn.name})`,`${r.act} by rule ${r.n} (priority ${r.p})`,r.act==='Allow'?'allow':'deny',dst.node)}
  if(block>=0)return;const r2=lookup(dst.subnet,a.ip),retFw=!!(r2&&r2.nh==='VirtualAppliance');
  if(retFw&&!viaFw)add('asym','Asymmetric return path',`Requests reach ${dst.name} directly over VNet peering, but its route table sends replies for ${r2.prefix} to ${r2.nhName}. The firewall never saw the request, so it drops the reply and the site times out.`,'deny',dst.node);
  else if(viaFw&&!retFw)add('asym','Asymmetric return path',`Requests pass the firewall, but replies return directly (${r2?r2.prefix+' → '+r2.nh:'no route'}).`,'warn',dst.node);
  else add('ret','Return traffic',viaFw?'Symmetric: replies go back through the firewall to the Application Gateway.':'Symmetric: replies go back over the peering to the Application Gateway.','info',dst.node)};
 const fwDetail=r=>r?`${r.act} by ${kindName(r.kind)} "${r.n}" (collection ${r.coll}${r.fqdn?', FQDN '+r.fqdn:''})`:`No rule matched, default deny`;
 const fwStep=rt=>{const f=SEC.fws.find(x=>x.ip===rt.nhIp);
  if(!f){add('route',`Next hop ${rt.nhName||rt.nhIp}`,'An NVA that this platform does not inspect (no rules modelled)','info',P[P.length-1]);forward();return}
  fwUsed=f;P.push(f.node);const r=fwEval(f,src,dst,port,tp);
  add('fw',`${f.vendor} ${f.name}`,fwDetail(r),r&&r.act==='Allow'?'allow':'deny',f.node);
  if(r&&r.act==='Allow'&&r.kind==='Network'&&dst.kind==='internet'&&(port===80||port===443))add('fw','Application rules skipped',`Network rule "${r.n}" already allows ${tp}/${port} to the Internet, so FQDN filtering${PAN?' (App-ID)':' (application rules)'} is never evaluated for this flow. Any website is reachable.`,'warn',f.node);
  if(r&&r.act==='Allow'&&dst.kind==='internet')add('nat','SNAT',`Source ${src.ip} translated to the ${PAN?'firewall untrust':'firewall public'} IP ${FWV.pip||'20.62.10.5'}`,'info',f.node);
  forward()};
 const routeStep=(rt,fromNode)=>{
  if(!rt){add('route','No route',`No effective route matches ${dst.ip}`,'deny',fromNode);return}
  const d=`${rt.src} ${rt.prefix} → ${rt.nh}${rt.nhName?' ('+rt.nhName+')':''}`;
  if(rt.nh==='None')add('route','UDR blackhole',d+'. Traffic is dropped.','deny',fromNode);
  else if(rt.nh==='VnetLocal'||rt.nh==='VNetPeering'){add('route',rt.nh==='VnetLocal'?'System route: same VNet (not inspected)':'System route: VNet peering',d,'allow',fromNode);if(dst.kind==='azure'){P.push(dst.node);dstNsgIn()}else forward()}
  else if(rt.nh==='VirtualAppliance'){add('route','Route to appliance',d,'allow',fromNode);fwStep(rt)}
  else if(rt.nh==='VirtualNetworkGateway'){add('route','Route to gateway',d,'allow',fromNode);if(dst.kind==='onprem')gwStep();else add('route','Gateway cannot reach this destination',d,'deny',fromNode)}
  else if(rt.nh==='Internet'){if(dst.kind==='internet'){add('route',rt.src==='UDR'?'UDR to Internet: firewall bypassed':'Default route to Internet',d,rt.src==='UDR'?'warn':'allow',fromNode);P.push('internet')}
   else add('route','No path to a private address',d+'. A private address cannot be reached through the Internet next hop.','deny',fromNode)}};
 if(src.kind==='azure'){const sn=SN[src.subnet];
  const av=avnmEval(sn.vnet,'out',src,dst,port,tp);let skip=false;
  if(av){add('avnm',`AVNM security admin rule (${av.grp})`,`${av.act} by "${av.n}" (priority ${av.p}). Evaluated before NSGs${av.act==='AlwaysAllow'?'; NSGs are skipped':''}.`,av.act==='Deny'?'deny':'allow',src.node);skip=av.act!=='Allow'}
  if(!skip&&src.nicNsg){const r=nsgEval(src.nicNsg,'out',src,dst,port,tp);add('nic',`NIC NSG ${src.nicNsg} outbound (${src.name})`,`${r.act} by rule ${r.n} (priority ${r.p})`,r.act==='Allow'?'allow':'deny',src.node)}
  if(!skip&&block<0){if(sn.nsg){const r=nsgEval(sn.nsg,'out',src,dst,port,tp);add('nsg',`NSG ${sn.nsg} outbound (${sn.name})`,`${r.act} by rule ${r.n} (priority ${r.p})`,r.act==='Allow'?'allow':'deny',src.node)}
  else add('nsg',`No NSG on ${sn.name}`,'Subnet has no network security group','info',src.node)}
  if(block<0&&dst.kind==='onprem'&&VN[sn.vnet].peer&&VN[sn.vnet].peer.useRemoteGateways===false)add('peer','Spoke prefix not advertised to on-premises',`Peering of ${VN[sn.vnet].name} does not use the hub gateway. Traffic can leave through the firewall, but on-premises has no route back to ${VN[sn.vnet].cidr}, so the connection fails.`,'deny',src.node);
  if(block<0)routeStep(lookup(sn.name,dst.ip),src.node);
  if(block<0&&dst.kind==='azure'&&fwUsed&&SN[dst.subnet]){const r2=lookup(dst.subnet,src.ip);if(r2&&r2.nh==='VirtualAppliance'&&r2.nhIp&&r2.nhIp!==fwUsed.ip){const o=SEC.fws.find(x=>x.ip===r2.nhIp);add('asym','Asymmetric return path',`Forward traffic used ${fwUsed.name}, but return traffic from ${SN[dst.subnet].name} goes to ${o?o.name:r2.nhIp}. Stateful firewalls drop such flows.`,'warn',dst.node)}}}
 else if(src.kind==='onprem'){const s=SITE[src.site],l=LINK[s.link];
  add('link',`${l.kind}: ${l.name}`,l.st==='Healthy'?'Link healthy':`${l.st}. ${l.what}`,l.st==='Down'?'deny':l.st==='Healthy'?'allow':'warn',s.link);P.push(s.link,s.gw);
  if(block<0)routeStep(lookup('GatewaySubnet',dst.ip),s.gw)}
 else if(dst.ingress)ingressPath();
 else{if(!dst.public)add('ingress','No public endpoint',`${dst.name} has no public IP, so it cannot be reached from the Internet`,'deny','internet');
  else{add('ingress','Internet ingress',`${dst.name} is published on a public IP`,'allow','internet');
   fwUsed=FWV;P.push(FWV.node);const fr=fwEval(FWV,src,dst,port,tp);
   add('fw',`${FWV.vendor} ${FWV.name}`,fwDetail(fr),fr&&fr.act==='Allow'?'allow':'deny',FWV.node);if(fr&&fr.act==='Allow')add('nat','DNAT',`${FWV.pip||'20.62.10.5'}:${port} translated to ${dst.ip}:${port}`,'info',FWV.node);
   if(block<0){P.push(dst.node);dstNsgIn()}}}
 if(block<0&&fwUsed&&!H.some(h=>h.kind==='asym'||h.kind==='ret'))add('ret','Return traffic',`Stateful: replies follow the same ${fwUsed.vendor} ${fwUsed.name} session.`,'info',P[P.length-1]);
 const Pn=P.filter((n,i)=>n!==P[i-1]);
 return{src,dst,port,tp,H,P:Pn,block,ok:block<0,warn:H.some(h=>h.res==='warn'),verdict:block>=0?'Blocked':H.some(h=>h.res==='warn')?'Allowed with warnings':'Allowed'}}

// ---------- canvas nodes ----------
const ND={internet:{x:700,y:46,w:190,h:46,t:'Internet',ic:'globe'},
 dc1:{x:120,y:190,w:230,h:190,t:'DC1 datacenter',s:'10.20.0.0/16 · BGP',box:1},'dc1-ad':{x:120,y:172,w:196,h:38,t:'AD-DNS',s:'10.20.0.4'},'dc1-ib':{x:120,y:224,w:196,h:38,t:'Infoblox',s:'10.20.5.10'},
 kol:{x:120,y:450,w:230,h:90,t:'Kolkata branch',s:'10.30.0.0/16 · static routes',box:1},mum:{x:120,y:700,w:230,h:90,t:'Mumbai branch',s:'10.40.0.0/16 · BGP',box:1},
 er:{x:345,y:190,w:112,h:34,t:'ExpressRoute',l:1},vpn:{x:345,y:450,w:112,h:34,t:'S2S VPN',l:1},sdw:{x:345,y:700,w:112,h:34,t:'SD-WAN',l:1},
 gwer:{x:525,y:190,w:104,h:48,t:'ER Gateway',s:'GatewaySubnet'},gwvpn:{x:525,y:450,w:104,h:48,t:'VPN Gateway',s:'GatewaySubnet'},sdnva:{x:525,y:700,w:104,h:48,t:'SD-WAN NVA',s:'snet-sdwan'},
 dnsr:{x:800,y:160,w:156,h:50,t:'DNS Private Resolver',s:'snet-dns-in / out'},azdns:{x:690,y:250,w:130,h:38,t:'Azure DNS',s:'168.63.129.16'},zones:{x:850,y:250,w:124,h:38,t:'Private DNS zones'},
 fw:{x:740,y:420,w:210,h:72,t:FWT,s:FWV.name+' · '+FWV.ip,ic:'fw'},
 hub:{x:675,y:437,w:470,h:705,box:1,vnet:'vnet-hub',top:85}};
if(ING)Object.assign(ND,{tm:{x:300,y:40,w:150,h:34,t:'Traffic Manager',s:'DNS only'},afd:{x:500,y:40,w:170,h:34,t:'Front Door + WAF',s:'global edge'},ing:{x:960,y:40,w:210,h:38,t:'vnet-ingress · App Gateway',s:'10.9.0.0/24 · Connectivity'}});
const SP0=T.vnets.filter(v=>v.role==='spoke').map(v=>v.id);
const LARGE=T.vnets.length>12;let LH=820;
const spokesNow=()=>{if(!LARGE)return SP0;const sb=S.vnet&&S.vnet!=='vnet-hub'?VN[S.vnet].sub:S.sub;return sb?T.vnets.filter(v=>v.sub===sb&&v.role==='spoke').map(v=>v.id):[]};
const cardsMode=()=>LARGE&&!S.sub&&!S.vnet;
const SUBSP=T.subs.filter(x=>T.vnets.some(v=>v.sub===x.id&&v.role==='spoke'));
function layout(){const SPn=spokesNow();let yy=92;const gap=LARGE?14:S.vnet?30:38;
 Object.keys(ND).forEach(k=>{if(k.startsWith('res:'))delete ND[k]});LH=820;
 if(cardsMode()){ND.busT={x:985,y:437,w:1,h:1};SUBSP.forEach((x,i)=>{const y=92+i*54;ND['sub:'+x.id]={x:1210,y:y+25,w:340,h:50,box:1,card:x.id};ND['busS:'+x.id]={x:985,y:y+34,w:1,h:1};T.vnets.filter(v=>v.sub===x.id&&v.role==='spoke').forEach((v,j)=>{ND[v.node]={x:1065+j*40,y:y+34,w:34,h:18,tile:1,card:x.id,vnet:v.id}})});LH=880;return}
 SPn.forEach(id=>{const v=VN[id],sn=T.subnets.filter(s=>s.vnet===id),ex=S.vnet===id,col=!!S.vnet&&!ex;
  const blocks=sn.map(s=>{const rs=RS.filter(r=>r.subnet===s.name),shown=rs.slice(0,S.subnet===s.name?30:6);return{s,rs,shown,more:rs.length-shown.length}});
  const bh=b=>30+(b.shown.length+(b.more?1:0))*26+6;
  const h=ex?56+blocks.reduce((a,b)=>a+bh(b),0)+4:LARGE?56:col?52:52+sn.length*30+8;
  const n={x:1190,y:yy+h/2,w:360,h,box:1,vnet:id,top:yy,ex,col,blocks:[]};
  if(ex){let by=yy+54;blocks.forEach(b=>{b.y=by;b.shown.forEach((r,i)=>{ND['res:'+r.id]={x:1196,y:by+30+i*26+11,w:300,h:22}});n.blocks.push(b);by+=bh(b)})}
  ND[v.node]=n;yy+=h+gap});
 if(LARGE){ND.other={x:1190,y:yy+26,w:360,h:48,box:1,other:1};T.vnets.forEach(v=>{if(v.role==='spoke'&&!SPn.includes(v.id))ND[v.node]=ND.other});LH=Math.max(820,yy+90)}}
const clip=(a,b)=>{const dx=b.x-a.x,dy=b.y-a.y;if(!dx&&!dy)return{x:a.x,y:a.y};const t=Math.min((a.w/2)/Math.abs(dx||1e-9),(a.h/2)/Math.abs(dy||1e-9));return{x:a.x+dx*Math.min(t,1),y:a.y+dy*Math.min(t,1)}};
function route(path){if(path.some(i=>ND[i]&&ND[i].tile)){const q=[];path.forEach((i,k)=>{const n=ND[i];if(n&&n.tile){if(k>0)q.push('busT','busS:'+n.card);q.push(i);if(k<path.length-1)q.push('busS:'+n.card,'busT')}else q.push(i)});path=q.filter((v,k)=>v!==q[k-1])}
 const ns=path.map(i=>ND[i]);const pts=ns.map(n=>({x:n.x,y:n.y}));
 if(ns.length>1){pts[0]=clip(ns[0],ns[1]);pts[pts.length-1]=clip(ns[ns.length-1],ns[ns.length-2])}return pts}
const lens=pts=>{const c=[0];for(let i=1;i<pts.length;i++)c.push(c[i-1]+Math.hypot(pts[i].x-pts[i-1].x,pts[i].y-pts[i-1].y));return c};

// ---------- styles ----------
const PR={HTTPS:{c:'#4cc9f0',s:'circle',n:'HTTPS 443'},HTTP:{c:'#7dd3fc',s:'circle',n:'HTTP 80'},SQL:{c:'#f97316',s:'square',n:'SQL 1433'},ADMIN:{c:'#a3e635',s:'tri',n:'SSH / RDP'},DNS:{c:'#ffb020',s:'diamond',n:'DNS 53'},LDAP:{c:'#c084fc',s:'hex',n:'LDAP / Kerberos'},SMB:{c:'#f472b6',s:'plus',n:'SMB 445'},ICMP:{c:'#e879f9',s:'inv',n:'ICMP'},BGP:{c:'#2dd4bf',s:'ring',n:'BGP 179'},LINK:{c:'#fde047',s:'bar',n:'Tunnel / circuit'},DNSFAIL:{c:'#ff4d6d',s:'dno',n:'DNS failure'},BLOCK:{c:'#ff4d6d',s:'x',n:'Blocked'}};
const SH={circle:'M-5 0a5 5 0 1 0 10 0a5 5 0 1 0-10 0',square:'M-5-5h10v10h-10z',tri:'M0-6L6 5H-6z',diamond:'M0-7L6 0 0 7-6 0z',hex:'M-3-6h6l4 6-4 6h-6l-4-6z',plus:'M-2-6h4v4h4v4h-4v4h-4v-4h-4v-4h4z',inv:'M0 6L6-5H-6z',ring:'M-5 0a5 5 0 1 0 10 0a5 5 0 1 0-10 0M-2.5 0a2.5 2.5 0 1 1 5 0a2.5 2.5 0 1 1-5 0',bar:'M-6-2h12v4h-12z',dno:'M0-7L6 0 0 7-6 0zM0-3.5L2.8 0 0 3.5-2.8 0z',x:'M-5-3l3-3 2 2 2-2 3 3-2 2 2 2-3 3-2-2-2 2-3-3 2-2z'};
const glyph=k=>`<svg viewBox="-8 -8 16 16"><path d="${SH[PR[k].s]}" fill="${PR[k].c}" fill-rule="evenodd"/></svg>`;
const SC={Healthy:'#3ddc97',Degraded:'#ffb020',Down:'#ff4d6d'};
const TYC={traffic:'#ff4d6d',dns:'#ffb020',route:'#b388ff',hybrid:'#38bdf8',nsg:'#fb923c'};

// ---------- state ----------
const S={excFor:'',app:'',role:'l1',secOnly:false,at:0,chg:0,blast:'',incident:false,wiOn:false,wiRes:null,play:0,pk:{src:{sub:'',rg:'',vnet:'',subnet:'',q:'',sel:''},dst:{sub:'',rg:'',vnet:'',subnet:'',q:'',sel:''}},sub:'',rg:'',vnet:'',subnet:'',res:'',node:'',tab:'details',trace:null,traceIn:null,dnsq:'',proto:{},layers:{traffic:true,routes:false,dns:false,nsg:false,asg:false,siem:false},detail:false,evSel:null,evOpen:null,siemSrc:'all',recQ:'',recF:'all',recN:40,rtype:{UDR:1,Static:1,BGP:1,System:0}};
Object.keys(PR).forEach(k=>S.proto[k]=true);
let DOTS=[],paused=false;
const svg=$('#svg');
const LAY=[['traffic','Traffic'],['routes','Routing'],['dns','DNS'],['nsg','NSG'],['asg','ASG'],['siem','SIEM']];

// ---------- SVG helpers ----------
const DEFS=`<defs><linearGradient id="ng" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1e3366"/><stop offset="1" stop-color="#121e3d"/></linearGradient>
<linearGradient id="bxg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#14224a"/><stop offset="1" stop-color="#0c1630"/></linearGradient>
<filter id="glow" x="-40%" y="-40%" width="180%" height="180%"><feGaussianBlur stdDeviation="4" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M40 0H0V40" fill="none" stroke="#4cc9f0" stroke-opacity=".07"/></pattern></defs><rect x="0" y="0" width="1400" height="4000" fill="url(#grid)"/>`;
const T_=(x,y,s,o={})=>`<text x="${x}" y="${y}" fill="${o.c||'#e8edf7'}" font-size="${o.z||14}" ${o.b?'font-weight="700"':''} text-anchor="${o.a||'middle'}" ${o.op?`opacity="${o.op}"`:''}>${esc(s)}</text>`;
const ASGC=a=>`hsl(${[...a].reduce((h,c)=>h*31+c.charCodeAt(0),7)%360},70%,60%)`;
function issuesOn(id){return ISS.filter(i=>i.node===id)}
let VIOL=[];
const SEVC={Critical:'#ff2e63',High:'#ff8c42',Medium:'#ffd23f',Low:'#6ec1ff',Info:'#8e9bb8'};
const evOn=id=>EVS().filter(e=>e.node===id);
const ICON={globe:(x,y)=>`<g transform="translate(${x} ${y})" fill="none" stroke="#4cc9f0" stroke-width="1.6"><circle r="10"/><ellipse rx="4.5" ry="10"/><path d="M-10 0H10"/></g>`,
 fw:(x,y)=>`<g transform="translate(${x} ${y})" fill="none" stroke="#ff9a5c" stroke-width="1.7"><rect x="-12" y="-11" width="24" height="22" rx="2"/><path d="M-12-4H12M-12 3H12M-4-11V-4M4-4V3M-4 3V11"/></g>`};
function badges(id,x,y,w,h,vn){let s='';const is=issuesOn(id);
 if(is.length)s+=`<circle class="ring" cx="${x+w}" cy="${y}" r="9" fill="#ff4d6d"/>${T_(x+w,y+4,is.length,{z:11,c:'#fff',b:1})}`;
 if(vn){const nv=VIOL.filter(v=>v.node===id).length;if(nv)s+=`<g><polygon points="${x+w-34},${y+8} ${x+w-25},${y-9} ${x+w-16},${y+8}" fill="#ffb020"/>${T_(x+w-25,y+6,nv,{z:10,c:'#1a1000',b:1})}</g>`}
 if(S.layers.siem){const ev=evOn(id);if(ev.length){const hi=ev.some(e=>e.sev==='Critical'||e.sev==='High');s+=`<g class="g" data-go="siem:node:${id}"><circle class="ring" cx="${x+w}" cy="${y+h}" r="10" fill="${hi?'#b388ff':'#7c6bd6'}"/>${T_(x+w,y+h+4,ev.length,{z:11,c:'#fff',b:1})}</g>`}}
 return s}
function nodeSVG(id,o={}){const n=ND[id],x=n.x-n.w/2,y=n.y-n.h/2,is=issuesOn(id),sel=S.node===id;
 const bc=n.l?SC[LINK[id].st]:sel?'#4cc9f0':is.length?'#ff4d6d':id==='fw'?'#ff9a5c':'#31488a';
 let s=`<g class="g" data-go="node:${id}"${o.dim?' opacity=".3"':''}><rect class="bx" x="${x}" y="${y}" width="${n.w}" height="${n.h}" rx="${n.l?17:10}" fill="url(#ng)" stroke="${bc}" stroke-width="${is.length||n.l||id==='fw'?2.2:1.4}" ${id==='fw'?'filter="url(#glow)"':''}/>`;
 const ox=n.ic?14:0;
 if(n.ic)s+=ICON[n.ic](x+24,n.y);
 if(n.s){s+=T_(n.x+ox,n.y-3,n.t,{z:14,b:1})+T_(n.x+ox,n.y+14,n.s,{z:11,c:'#8e9bb8'})}else s+=T_(n.x+ox,n.y+5,n.t,{z:n.l?13:14,b:1});
 return s+'</g>'+badges(id,x,y,n.w,n.h,false)}
function boxSVG(id,title,sub,dim){const n=ND[id],x=n.x-n.w/2,y=n.y-n.h/2,sel=S.vnet===n.vnet;
 let s=`<g class="g" data-go="vnet:${n.vnet}"${dim?' opacity=".35"':''}><rect class="bx" x="${x}" y="${y}" width="${n.w}" height="${n.h}" rx="14" fill="url(#bxg)" stroke="${sel?'#4cc9f0':'#2f4b8f'}" stroke-width="${sel?2.4:1.5}" ${sel?'filter="url(#glow)"':''}/>${T_(x+14,y+24,title,{a:'start',b:1,z:15})}${T_(x+14,y+41,sub,{a:'start',z:11,c:'#8e9bb8'})}`;
 if(n.ex)s+=`<g class="g" data-go="tenant:"><text x="${x+n.w-14}" y="${y+24}" text-anchor="end" font-size="12" fill="#8e9bb8">Collapse ✕</text></g>`;
 return s+'</g>'+badges(id,x,y,n.w,n.h,true)}
function chipSVG(s,x,y,w,dim){const L=S.layers,sel=S.subnet===s.name;
 let t=`<g class="g" data-go="subnet:${s.name}"${dim?' opacity=".3"':''}><rect class="bx" x="${x}" y="${y}" width="${w}" height="26" rx="7" fill="#1a2a55" stroke="${sel?'#4cc9f0':'#35509a'}" stroke-width="${sel?2.2:1}"/>${T_(x+9,y+17,s.name,{a:'start',z:12,b:1})}${T_(x+(w>330?150:132),y+17,s.cidr,{a:'start',z:11,c:'#8e9bb8'})}`;
 let bx=x+w-8;
 const nv=VIOL.filter(v=>v.subs.includes(s.name)).length;
 if(nv){t+=`<g><polygon points="${bx-20},${y+21} ${bx-11},${y+4} ${bx-2},${y+21}" fill="#ffb020"/>${T_(bx-11,y+19,nv,{z:10,c:'#1a1000',b:1})}</g>`;bx-=26}
 if(L.nsg&&s.nsg){t+=`<rect x="${bx-58}" y="${y+5}" width="58" height="16" rx="8" fill="#fb923c"/>${T_(bx-29,y+17,'NSG '+NSG[s.nsg].rules.length,{z:10,c:'#04101a',b:1})}`;bx-=64}
 if(L.routes&&s.rt){const bad=(RT.tables[s.rt]||[]).some(r=>r.nh==='None'||r.nh==='Internet');t+=`<rect x="${bx-40}" y="${y+5}" width="40" height="16" rx="8" fill="${bad?'#ff4d6d':'#b388ff'}"/>${T_(bx-20,y+17,'RT',{z:10,c:'#04101a',b:1})}`;bx-=46}
 if(L.asg){const as=[...new Set(RS.filter(r=>r.subnet===s.name).flatMap(r=>r.asgs))];as.slice(0,3).forEach((a,i)=>{t+=`<circle cx="${bx-6-i*14}" cy="${y+13}" r="5" fill="${ASGC(a)}"><title>${a}</title></circle>`})}
 return t+'</g>'}

// ---------- dot builders ----------
function addDot(pts,k,o={}){const c=lens(pts);DOTS.push({pts,c,len:c[c.length-1],k,sp:o.sp||70,off:o.off||0,stop:o.stop||1,flick:o.flick,size:o.size||1})}
function addDots(pts,k,n,o={}){const L=lens(pts)[pts.length-1]*(o.stop||1);for(let i=0;i<n;i++)addDot(pts,k,{...o,off:i*(L/n)})}
function stopPoint(pts,f){const c=lens(pts),d=c[c.length-1]*f;for(let i=1;i<pts.length;i++)if(c[i]>=d){const t=(d-c[i-1])/((c[i]-c[i-1])||1);return{x:pts[i-1].x+(pts[i].x-pts[i-1].x)*t,y:pts[i-1].y+(pts[i].y-pts[i-1].y)*t}}return pts[pts.length-1]}
function blockMark(pts,f,label){const p=stopPoint(pts,f);const w=Math.min(label.length*6.2+16,300);
 return `<g><circle class="ring" cx="${p.x}" cy="${p.y}" r="13" fill="#ff4d6d" opacity=".35"/><path d="${SH.x}" transform="translate(${p.x} ${p.y}) scale(1.7)" fill="#ff4d6d"/><rect x="${p.x-w/2}" y="${p.y+17}" width="${w}" height="18" rx="4" fill="#2a0d17" stroke="#ff4d6d"/>${T_(p.x,p.y+30,label,{z:11,c:'#ffb3c1'})}</g>`}
function flowShown(k){return (k==='DNS'?S.layers.dns:S.layers.traffic)&&S.proto[k]!==false}

// ---------- standards (policy) engine ----------
let POL=JSON.parse(JSON.stringify(ST.policies));
try{const sv=JSON.parse(localStorage.getItem('nm_pol_'+MODE));if(Array.isArray(sv))POL=sv}catch(e){}
if(!POL.some(p=>p.type==='ingress-waf'))POL.push({id:'p-ing-waf',name:'Internet ingress passes a WAF in Prevention mode, with symmetric routing',type:'ingress-waf',sev:'High',on:true,fix:'Set the WAF policy to Prevention, and make the request and reply paths match.'});
const savePol=()=>{try{localStorage.setItem('nm_pol_'+MODE,JSON.stringify(POL))}catch(e){}};
const PTYPES={'ingress-waf':{n:'Ingress: WAF in Prevention mode and symmetric routing',p:[]},'nsg-no-internet-ports':{n:'NSG: ports open to the Internet',p:[['ports','Ports, comma separated']]},
 'subnet-requires-nsg':{n:'Subnet must have an NSG',p:[['exempt','Exempt subnets, comma separated']]},
 'spoke-udr-default-fw':{n:'Spoke default route goes to the firewall',p:[]},
 'vnet-dns':{n:'Spoke VNet DNS server',p:[['value','Required DNS server IP']]},
 'pe-dns-record':{n:'Private endpoint has a DNS record',p:[]},
 'no-public-ip':{n:'No public IP on resource types',p:[['types','Resource types, comma separated']]},
 'naming':{n:'Naming standard',p:[['scope','Scope: vnet or subnet'],['regex','Regular expression']]},
 'cidr-prefix':{n:'VNet address prefix',p:[['prefix','Required prefix, e.g. 10.']]}};
function evalPolicies(){const V=[];
 POL.filter(p=>p.on).forEach(p=>{const P=p.params||{};
  const add=(scope,id,node,subs,title,detail)=>V.push({pid:p.id,pn:p.name,sev:p.sev,scope,id,node,subs,title,detail,fix:p.fix});
  const vnode=vid=>VN[vid].node;
  try{switch(p.type){
   case 'nsg-no-internet-ports':{const ports=String(P.ports||'').split(',').map(x=>+x.trim()).filter(Boolean);
    SEC.nsgs.forEach(n=>n.rules.forEach(r=>{if(r.dir!=='in'||r.act!=='Allow'||!/^(\*|Internet|0\.0\.0\.0\/0)$/.test(r.src.trim()))return;
     const m=ports.filter(pt=>portM(r.port,pt));if(!m.length)return;
     const sn=T.subnets.filter(s=>s.nsg===n.id);
     add('nsg',n.id,sn[0]?vnode(sn[0].vnet):'',sn.map(s=>s.name),`${n.id}: rule ${r.n} allows ${m.join(', ')} from ${r.src==='*'?'any source':r.src}`,`Rule priority ${r.p}, port ${r.port}, applied to ${sn.map(s=>s.name).join(', ')||'no subnet'}.`)}));break}
   case 'subnet-requires-nsg':{const ex=String(P.exempt||'').split(',').map(x=>x.trim());
    T.subnets.filter(s=>!s.nsg&&!ex.includes(s.name)).forEach(s=>add('subnet',s.name,vnode(s.vnet),[s.name],`${s.name} has no NSG`,`${VN[s.vnet].name} / ${s.name}`));break}
   case 'spoke-udr-default-fw':T.subnets.filter(s=>VN[s.vnet].role==='spoke').forEach(s=>{const r=lookup(s.name,'8.8.8.8');
     if(!(r&&r.nh==='VirtualAppliance'&&r.nhIp===FWV.ip))add('subnet',s.name,vnode(s.vnet),[s.name],`${s.name}: default route does not go to ${FWV.name}`,r?`Effective: ${r.src} ${r.prefix} → ${r.nh}`:'No default route')});break;
   case 'vnet-dns':T.vnets.filter(v=>v.role==='spoke'&&!v.dns.includes(P.value||'')).forEach(v=>add('vnet',v.id,v.node,[],`${v.name} does not use DNS server ${P.value}`,`Current: ${v.dns}`));break;
   case 'pe-dns-record':ST.pes.filter(pe=>!pe.record).forEach(pe=>add('pe',pe.id,vnode(SN[pe.subnet].vnet),[pe.subnet],`${pe.name} has no DNS record`,`Zone ${pe.zone} has no A record for ${pe.target}.`));break;
   case 'no-public-ip':{const ty=String(P.types||'').split(',').map(x=>x.trim());RS.filter(r=>r.public&&ty.includes(r.type)).forEach(r=>add('res',r.id,vnode(SN[r.subnet].vnet),[r.subnet],`${r.name} has a public IP`,`${r.type} in ${r.subnet}`));break}
   case 'naming':{const re=new RegExp(P.regex||'.*');
    if(P.scope==='subnet')T.subnets.filter(s=>!re.test(s.name)).forEach(s=>add('subnet',s.name,vnode(s.vnet),[s.name],`Subnet name ${s.name} breaks the standard`,`Expected ${P.regex}`));
    else T.vnets.filter(v=>!re.test(v.name)).forEach(v=>add('vnet',v.id,v.node,[],`VNet name ${v.name} breaks the standard`,`Expected ${P.regex}`));break}
   case 'cidr-prefix':T.vnets.filter(v=>!v.cidr.startsWith(P.prefix||'')).forEach(v=>add('vnet',v.id,v.node,[],`${v.name} address space ${v.cidr} is outside ${P.prefix}`,''));break;
  }}catch(e){}});
 return V}

// ---------- flows ----------
function mkFlows(keep){const out=[],seen={};
 RS.forEach(r=>{[...r.o.map(f=>[r.id,f.peer,f]),...r.i.map(f=>[f.peer,r.id,f])].forEach(([s,d,f])=>{const key=s+'>'+d+':'+f.port;if(seen[key]||!keep(s,d))return;seen[key]=1;out.push({s,d,f,tr:trace(s,d,f.port,f.tp)})})});return out}
let ALLF=mkFlows(()=>true);window.NM={get ING(){return ING},trace,EP,RS,SN,RT,VN,get ALLF(){return ALLF},get CHG(){return CHG}};
function visFlows(){if(S.blast){const B=blastSet(S.blast);return ALLF.filter(x=>B.has(x))}if(S.incident)return ALLF.filter(x=>!x.tr.ok||x.tr.warn);if(S.role==='sec')return visFlows0().filter(x=>!x.tr.ok||x.tr.warn||EP[x.s].kind==='internet'||EP[x.d].kind==='internet'||x.f.port===22||x.f.port===3389);return visFlows0()}
function visFlows0(){return ALLF.filter(({s,d})=>{const a=EP[s],b=EP[d];if(S.rg&&!S.vnet){const inR=e=>e.vnet&&VN[e.vnet].rg===S.rg;return inR(a)||inR(b)}if(LARGE&&S.sub&&!S.vnet){const inS=e=>e.vnet&&VN[e.vnet].sub===S.sub;return inS(a)||inS(b)}
 if(!S.vnet)return true;
 if(S.res)return s===S.res||d===S.res;if(S.subnet)return a.subnet===S.subnet||b.subnet===S.subnet;return a.vnet===S.vnet||b.vnet===S.vnet})}
const exNode=()=>S.vnet&&S.vnet!=='vnet-hub'?VN[S.vnet].node:null;
function mapP(P,s,d){const ex=exNode();if(!ex)return P;let Q=P.slice();
 if(Q.length===1&&Q[0]===ex&&s.node===ex&&d.node===ex&&ND['res:'+s.id]&&ND['res:'+d.id])return['res:'+s.id,'res:'+d.id];
 if(Q[0]===ex&&s.node===ex&&ND['res:'+s.id])Q[0]='res:'+s.id;
 const l=Q.length-1;if(Q[l]===ex&&d.node===ex&&ND['res:'+d.id])Q[l]='res:'+d.id;return Q}
const blockIdx=(Pm,tr)=>{const bn=tr.H[tr.block].node;let j=Pm.indexOf(bn);if(j<0){const ex=exNode();if(ex&&bn===ex)j=tr.P[0]===ex?0:Pm.length-1}return j};

// ---------- tenant view ----------
function recBadge(id,x,y){const r=RECBY[id];if(!r)return `<circle cx="${x}" cy="${y}" r="4" fill="#4cc9f0"/>`;const c=RSC[r.state];return `<circle cx="${x}" cy="${y}" r="7" fill="${c}"><title>${esc(r.fqdn)}: ${r.state}</title></circle>`+(r.state==='up'?`<path d="M${x-3.2} ${y} L${x-.8} ${y+2.6} L${x+3.4} ${y-2.8}" fill="none" stroke="#04101a" stroke-width="1.8"/>`:r.state==='warn'?T_(x,y+3.5,'!',{z:10,c:'#1a1000',b:1}):`<path d="M${x-2.6} ${y-2.6} L${x+2.6} ${y+2.6} M${x+2.6} ${y-2.6} L${x-2.6} ${y+2.6}" stroke="#1a0006" stroke-width="1.8"/>`)}
function getQ(id){const q=DNS.queries.find(x=>x.id===id);if(q||!String(id).startsWith('rec:'))return q;
 const r=RECBY[id.slice(4)],e=EP[r.res],vn=VN[e.vnet],dev=vn.dns.includes('10.20.5.10');
 const steps=dev?[{node:vn.node,t:`${e.name} asks its VNet DNS server 10.20.5.10`},{node:'dc1-ib',t:`Infoblox answers ${r.got}`}]:[{node:vn.node,t:`${e.name} asks its VNet DNS server`},{node:'dnsr',t:'Private Resolver inbound receives the query'},{node:'zones',t:r.state==='down'?`Zone ${r.zone}: no record for ${r.fqdn}`:`Zone ${r.zone}: A ${r.value}`}];
 return{id,name:r.fqdn,client:e.name,qt:'A',ms:r.ms,result:r.state==='down'?r.got+' (failed)':'NOERROR '+r.got,fail:r.state==='down'?steps.length-1:null,steps,cause:r.cause,fix:r.fix}}
function cardSVG(x){const c=ND['sub:'+x.id],vs=T.vnets.filter(v=>v.sub===x.id&&v.role==='spoke'),nodes=new Set(vs.map(v=>v.node));
 const nres=RS.filter(r=>SN[r.subnet]&&VN[SN[r.subnet].vnet].sub===x.id).length,is=ISS.filter(i=>nodes.has(i.node)).length,pv=VIOL.filter(v=>nodes.has(v.node)).length,ev=S.layers.siem?SI.events.filter(e=>nodes.has(e.node)).length:0;
 const X=c.x-c.w/2,Y=c.y-c.h/2;
 let g=`<g class="g" data-go="sub:${x.id}"><rect class="bx" x="${X}" y="${Y}" width="${c.w}" height="${c.h}" rx="10" fill="url(#bxg)" stroke="${is?'#ff4d6d':pv?'#ffb020':'#2f4b8f'}" stroke-width="1.6"/>${T_(X+10,Y+14,x.name,{a:'start',b:1,z:11})}${T_(X+c.w-8,Y+14,`${vs.length} VNets · ${nres} res`,{a:'end',z:9,c:'#8e9bb8'})}</g>`;
 vs.forEach(v=>{const n=ND[v.node],bad=ISS.some(q=>q.node===v.node),wr=VIOL.some(q=>q.node===v.node),col=bad?'#ff4d6d':wr?'#ffb020':'#3ddc97';
  g+=`<g class="g" data-go="vnet:${v.id}"><rect class="bx" x="${n.x-17}" y="${n.y-9}" width="34" height="18" rx="4" fill="#0d1a3a" stroke="${col}" stroke-width="1.6"><title>${esc(v.name)}</title></rect>${T_(n.x,n.y+3,v.node.replace('spoke-',''),{z:8,c:'#cfe0ff'})}</g>`});
 if(is)g+=`<circle class="ring" cx="${X+c.w}" cy="${Y}" r="8" fill="#ff4d6d"/>${T_(X+c.w,Y+3.5,is,{z:10,c:'#fff',b:1})}`;
 if(ev)g+=`<circle class="ring" cx="${X+c.w}" cy="${Y+c.h}" r="8" fill="#b388ff"/>${T_(X+c.w,Y+c.h+3.5,ev,{z:10,c:'#fff',b:1})}`;
 return g}
function dimVnet(id){return (S.sub&&VN[id].sub!==S.sub)||(S.rg&&VN[id].rg!==S.rg)}
function tenantView(){layout();DOTS=[];svg.setAttribute('viewBox','0 0 1400 '+LH);const SPn=spokesNow(),CARDS=cardsMode();
 const L=S.layers,hub=ND.hub,foc=!!S.vnet;let g=DEFS,lbl='';
 // radar rings behind the firewall
 g+=`<g>${[0,1,2].map(i=>`<circle class="rad" style="animation-delay:${i}s" cx="${ND.fw.x}" cy="${ND.fw.y}" r="70" fill="none" stroke="#ff9a5c" stroke-width="1.5"/>`).join('')}</g>`;
 g+=boxSVG('hub',`${VN['vnet-hub'].name} · hub`,`${VN['vnet-hub'].cidr} · ${T.subs.find(s=>s.id===VN['vnet-hub'].sub).name} / ${VN['vnet-hub'].rg}`,dimVnet('vnet-hub')||(foc&&S.vnet!=='vnet-hub'));
 let ln='';const mid=(p,t)=>stopPoint(p,.5);
 const pill=(p,txt,c,dy=0)=>{const m=stopPoint(p,.5);return `<rect x="${m.x-txt.length*3.1-7}" y="${m.y-9+dy}" width="${txt.length*6.2+14}" height="17" rx="8" fill="#0a0f1d" stroke="${c}"/>${T_(m.x,m.y+3+dy,txt,{z:10,c})}`};
 const edge=(a,b,c,w,dash,lab)=>{const p=route([a,b]),q=p.map(z=>z.x+','+z.y).join(' ');ln+=`<polyline points="${q}" fill="none" stroke="#17295a" stroke-width="${w+7}" stroke-linecap="round" opacity=".75"/><polyline points="${q}" fill="none" stroke="${c}" stroke-width="${w}" ${dash?`stroke-dasharray="${dash}"`:''} opacity=".9"/>`;if(lab)ln+=pill(p,lab,c)};
 [['dc1','er','er'],['er','gwer','er'],['kol','vpn','vpn'],['vpn','gwvpn','vpn'],['mum','sdw','sdw'],['sdw','sdnva','sdw']].forEach(([a,b,l])=>edge(a,b,SC[LINK[l].st],4));
 {const a=ND.er,b=ND.gwer;ln+=`<path d="M${a.x+56} ${a.y+12} L${b.x-52} ${b.y+12}" stroke="#ff4d6d" stroke-width="2.4" stroke-dasharray="6 5"/>`}
 ['gwer','gwvpn','sdnva'].forEach(i=>edge(i,'fw','#2f4b8f',3));
 if(CARDS){edge('fw','busT','#3a63c4',4);ln+=`<line x1="985" y1="${ND['busS:'+SUBSP[0].id].y}" x2="985" y2="${ND['busS:'+SUBSP[SUBSP.length-1].id].y}" stroke="#3a63c4" stroke-width="3"/>`;SUBSP.forEach(x=>{const b=ND['busS:'+x.id],vs=T.vnets.filter(v=>v.sub===x.id&&v.role==='spoke'),e=ND[vs[vs.length-1].node];ln+=`<line x1="985" y1="${b.y}" x2="${e.x}" y2="${b.y}" stroke="#2f4b8f" stroke-width="2"/>`})}else{SPn.forEach(v=>edge('fw',VN[v].node,'#2f4b8f',3));if(LARGE)edge('fw','other','#2c3d6b',2,'5 5')}
 if(ING){ln+=`<line x1="375" y1="40" x2="605" y2="40" stroke="#ffb020" stroke-width="1.5" stroke-dasharray="3 4"/>`;edge('internet','afd','#4cc9f0',3);edge('afd','ing','#4cc9f0',3,'6 4');edge('ing','fw','#7c5cff',2.5,'6 4');const n2=VN[SN[ING.b2.subnet].vnet].node;if(ND[n2])edge('ing',n2,'#ffb020',2,'4 4')}
 edge('fw','internet','#4cc9f0',4,null,`Internet path via ${FWV.vendor==='Azure Firewall'?'Azure Firewall':'Palo Alto'}`);
 if(!CARDS)SPn.forEach(v=>{const n=ND[VN[v].node];ln+=`<line x1="${hub.x+hub.w/2}" y1="${n.y}" x2="${n.x-n.w/2}" y2="${n.y}" stroke="#2c3d6b" stroke-width="2" stroke-dasharray="2 4"/>`});
 // spokes with a UDR to the Internet skip the firewall: draw the bypass path in red
 const seenB={};T.subnets.filter(s=>VN[s.vnet].role==='spoke').forEach(s=>{const r=lookup(s.name,'8.8.8.8');const key=ND[VN[s.vnet].node]&&VN[s.vnet].node;if(r&&r.nh==='Internet'&&ND[key]&&!seenB[ND[key].card||ND[key].other||key]){seenB[ND[key].card||ND[key].other||key]=1;const p=route([VN[s.vnet].node,'internet']);ln+=`<polyline points="${p.map(z=>z.x+','+z.y).join(' ')}" fill="none" stroke="#ff4d6d" stroke-width="2.4" stroke-dasharray="7 6" class="mv"/>`+(CARDS||ND[key].other?'':pill(p,`Bypass: ${VN[s.vnet].name} UDR → Internet`,'#ff4d6d',-6))}});
 g+=ln;
 // hub subnets
 const hs=T.subnets.filter(s=>s.vnet==='vnet-hub');
 g+=T_(hub.x-hub.w/2+142,hub.y-hub.h/2+475,'Hub subnets',{a:'start',z:11,c:'#8e9bb8'});
 hs.forEach((s,i)=>{g+=chipSVG(s,hub.x-hub.w/2+140,hub.y-hub.h/2+487+i*31,hub.w-154,foc&&S.vnet!=='vnet-hub'||(S.vnet==='vnet-hub'&&S.subnet&&S.subnet!==s.name))});
 // spokes
 if(CARDS)SUBSP.forEach(x=>{g+=cardSVG(x)});
 if(LARGE&&!CARDS){const o=ND.other;g+=`<g class="g" data-go="tenant:"><rect class="bx" x="${o.x-o.w/2}" y="${o.y-o.h/2}" width="${o.w}" height="${o.h}" rx="12" fill="#0d1630" stroke="#2c3d6b" stroke-dasharray="5 4"/>${T_(o.x,o.y-2,'Other subscriptions',{z:13,b:1})}${T_(o.x,o.y+14,'Click to return to all subscriptions',{z:10,c:'#8e9bb8'})}</g>`}
 SPn.forEach(v=>{const V=VN[v],n=ND[V.node],d=dimVnet(v);
  g+=boxSVG(V.node,V.name,(n.col||LARGE&&!n.ex)?`${V.cidr} · ${T.subnets.filter(s=>s.vnet===v).length} subnets · ${RS.filter(r=>SN[r.subnet]&&SN[r.subnet].vnet===v).length} resources`:`${V.cidr} · ${T.subs.find(s=>s.id===V.sub).name} / ${V.rg}`,d);
  if(n.ex){n.blocks.forEach(b=>{const dimS=S.subnet&&S.subnet!==b.s.name;g+=chipSVG(b.s,n.x-n.w/2+12,b.y,n.w-24,dimS);
    b.shown.forEach(r=>{const rn=ND['res:'+r.id],sel=S.res===r.id,dm=(S.res&&!sel)||dimS;
     g+=`<g class="g" data-go="res:${r.id}"${dm?' opacity=".45"':''}><rect class="bx" x="${rn.x-rn.w/2}" y="${rn.y-11}" width="${rn.w}" height="22" rx="5" fill="#1b2d5c" stroke="${sel?'#4cc9f0':'#2f4b8f'}" stroke-width="${sel?2:1}"/>${recBadge(r.id,rn.x-rn.w/2+11,rn.y)}${T_(rn.x-rn.w/2+22,rn.y+4,r.name.split(' (')[0],{a:'start',z:11,b:1})}${T_(rn.x+rn.w/2-8,rn.y+4,r.ip+' · '+r.type,{a:'end',z:10,c:'#8e9bb8'})}`;
     if(L.asg)r.asgs.slice(0,2).forEach((a,j)=>{g+=`<rect x="${rn.x-30+j*70}" y="${rn.y-7}" width="64" height="14" rx="7" fill="${ASGC(a)}"/>${T_(rn.x+2+j*70,rn.y+3,a,{z:9,c:'#04101a',b:1})}`});
     g+='</g>'});if(b.more){const my=b.y+30+b.shown.length*26+11;g+=T_(n.x,my+4,`+ ${b.more} more resources. Select this subnet to list them.`,{z:10,c:'#8e9bb8'})}})}
  else if(!n.col&&!LARGE)T.subnets.filter(s=>s.vnet===v).forEach((s,i)=>{g+=chipSVG(s,n.x-n.w/2+12,n.top+52+i*30,n.w-24,d)})});
 // on-prem
 ['dc1','kol','mum'].forEach(id=>{const n=ND[id];g+=`<g class="g" data-go="node:${id}"><rect class="bx" x="${n.x-n.w/2}" y="${n.y-n.h/2}" width="${n.w}" height="${n.h}" rx="14" fill="url(#bxg)" stroke="${S.node===id?'#4cc9f0':'#2f4b8f'}" stroke-width="1.6"/>${T_(n.x-n.w/2+14,n.y-n.h/2+24,n.t,{a:'start',b:1,z:15})}${T_(n.x-n.w/2+14,n.y-n.h/2+41,n.s,{a:'start',z:11,c:'#8e9bb8'})}</g>`});
 ['dc1-ad','dc1-ib'].forEach(i=>g+=nodeSVG(i));
 if(ING){['tm','afd','ing'].forEach(i=>g+=nodeSVG(i))}g+=nodeSVG('internet');['er','vpn','sdw','gwer','gwvpn','sdnva','dnsr','fw'].forEach(i=>g+=nodeSVG(i));
 if(L.dns||S.dnsq)['azdns','zones'].forEach(i=>g+=nodeSVG(i));
 g+=T_(120,84,'On-premises',{c:'#8e9bb8',z:12})+T_(345,84,'Hybrid links',{c:'#8e9bb8',z:12})+T_(1210,70,CARDS?'Spoke VNets by subscription (click a VNet or a subscription)':LARGE?'VNets in '+T.subs.find(x=>x.id===S.sub||S.vnet&&x.id===VN[S.vnet].sub).name:'Spoke VNets',{c:'#8e9bb8',z:12});
 if(L.routes){const rl=(a,b,c,txt,off=0)=>{const p=route([a,b]);g+=`<polyline class="mv" points="${p.map(q=>q.x+','+q.y).join(' ')}" fill="none" stroke="${c}" stroke-width="3" stroke-dasharray="7 5"/>`+pill(p,txt,c,off)};
  if(!CARDS)SPn.forEach((v,i)=>rl(VN[v].node,'fw','#b388ff','UDR 0.0.0.0/0 → FW',(i-1.5)*18%40));
  rl('er','gwer','#2dd4bf','BGP 10.20.0.0/16',-24);rl('vpn','gwvpn','#f0abfc','Static 10.30.0.0/16',-24);rl('sdw','sdnva','#2dd4bf','BGP 10.40.0.0/16',-24)}
 if(L.dns||S.dnsq){DNS.edges.forEach(e=>{const p=route(e.path);g+=`<polyline class="mv" points="${p.map(q=>q.x+','+q.y).join(' ')}" fill="none" stroke="#ffb020" stroke-width="2.2" stroke-dasharray="3 6" opacity=".85"/>`;const m=stopPoint(p,.5);if(!S.dnsq)g+=T_(m.x,m.y-6,e.label,{z:10,c:'#ffd27a'})})}
 // traffic
 let VF=visFlows();if(LARGE&&VF.length>70&&!S.res){VF=[...VF.filter(x=>!x.tr.ok).slice(0,15),...VF.filter(x=>x.tr.ok).sort((a,b)=>b.f.mbps-a.f.mbps).slice(0,55)]}
 VF.forEach(({s,d,f,tr})=>{if(!flowShown(f.k))return;const sE=EP[s],dE=EP[d],Pm=mapP(tr.P,sE,dE);if(Pm.length<2||Pm.every(n=>n===Pm[0]))return;
  const pts=route(Pm),n=CARDS?1:Math.max(1,Math.min(5,Math.round(f.mbps/90)+1));
  if(!tr.ok){const c=lens(pts),j=blockIdx(Pm,tr);const stopF=j>0?Math.max(.12,c[Math.min(j,c.length-1)]/c[c.length-1]):.12;
   addDots(pts,f.k,2,{stop:stopF,sp:55});lbl+=blockMark(pts,stopF,tr.H[tr.block].title)}
  else addDots(pts,f.k,n,{flick:tr.warn});
  if(f.dnsFail&&tr.ok)addDots(pts,'DNSFAIL',1,{stop:.7,sp:50})});
 if(!foc||S.vnet==='vnet-hub')FL.forEach(f=>{if(S.proto[f.k]===false)return;addDots(route(f.path),f.k,f.n,{flick:f.state==='degraded',sp:60})});
 if(S.dnsq){const q=getQ(S.dnsq),nodes=q.steps.map(s=>s.node).filter((n,i,a)=>n!==a[i-1]);const pts=route(nodes);
  g+=`<polyline points="${pts.map(p=>p.x+','+p.y).join(' ')}" fill="none" stroke="#ffb020" stroke-width="7" opacity=".25" stroke-linejoin="round"/>`;
  const fail=q.fail!=null?nodes.indexOf(q.steps[q.fail].node):-1;let stopF=1;if(fail>=0){const c=lens(pts);stopF=Math.max(.1,c[fail]/c[c.length-1])}
  addDots(pts,fail>=0?'DNSFAIL':'DNS',3,{stop:stopF,sp:60,size:1.4});
  q.steps.forEach((s,i)=>{const n=ND[s.node];if(!n)return;g+=`<circle cx="${n.x-n.w/2+2}" cy="${n.y-n.h/2+2}" r="10" fill="${q.fail===i?'#ff4d6d':'#ffb020'}"/>${T_(n.x-n.w/2+2,n.y-n.h/2+6,i+1,{z:11,c:'#04101a',b:1})}`});
  if(fail>=0)lbl+=blockMark(pts,stopF,'DNS failure: '+q.result)}
 if(S.trace){const tr=S.trace,Pm=mapP(tr.P,tr.src,tr.dst),pts=route(Pm),col=tr.verdict==='Blocked'?'#ff4d6d':tr.warn?'#ffb020':'#3ddc97';
  g+=`<polyline points="${pts.map(p=>p.x+','+p.y).join(' ')}" fill="none" stroke="${col}" stroke-width="9" opacity=".28" stroke-linejoin="round"/><polyline points="${pts.map(p=>p.x+','+p.y).join(' ')}" fill="none" stroke="${col}" stroke-width="3" stroke-linejoin="round"/>`;
  let stopF=1;if(!tr.ok){const j=blockIdx(Pm,tr),c=lens(pts);stopF=j>0?Math.max(.1,c[j]/c[c.length-1]):.1;lbl+=blockMark(pts,stopF,tr.H[tr.block].title)}
  addDots(pts,S.traceIn.k,4,{stop:stopF,sp:80,size:1.5})}
 if(S.evSel){const e=EVS().find(x=>x.id===S.evSel),n=e&&ND[e.node];if(n)lbl+=`<g><circle class="rad" cx="${n.x}" cy="${n.y}" r="${Math.max(n.w,n.h)/2+10}" fill="none" stroke="#b388ff" stroke-width="3"/><rect x="${n.x-90}" y="${n.y-n.h/2-26}" width="180" height="20" rx="10" fill="#2a1a5a" stroke="#b388ff"/>${T_(n.x,n.y-n.h/2-12,(e.src==='sentinel'?'Sentinel: ':'Splunk: ')+e.kind,{z:11,c:'#e5d9ff'})}</g>`}
 g+=lbl;svg.innerHTML=g+'<g id="dots"></g>';bindDots()}
// ---------- scope view (VNet / subnet / resource) ----------
function scopeView(){DOTS=[];const L=S.layers,vn=VN[S.vnet];let g='',lbl='';
 const sbs=T.subnets.filter(s=>s.vnet===vn.id);let y=120;const bx=[];
 sbs.forEach(s=>{const rs=RS.filter(r=>r.subnet===s.name),nr=L.nsg&&s.nsg?NSG[s.nsg].rules.length:0,hdr=48+(L.routes?20:0),nh=nr?nr*15+8:0,h=hdr+nh+Math.max(rs.length,1)*34+10;bx.push({s,rs,y,h,hdr,nh});y+=h+14});
 const H=Math.max(820,y+30);svg.setAttribute('viewBox',`0 0 1400 ${H}`);
 const BX=360,BW=680;
 g+=`<rect x="${BX-10}" y="64" width="${BW+20}" height="${H-90}" rx="14" fill="#0e1730" stroke="#2c3d6b"/>`;
 g+=T_(BX+4,92,vn.name,{a:'start',b:1,z:17})+T_(BX+4,110,`${vn.cidr} · ${T.subs.find(s=>s.id===vn.sub).name} / ${vn.rg} · DNS: ${vn.dns}`,{a:'start',z:11,c:'#8e9bb8'});
 const vis=RS.filter(r=>SN[r.subnet].vnet===vn.id&&(!S.subnet||r.subnet===S.subnet)&&(!S.res||r.id===S.res));
 const rowY={};
 bx.forEach(b=>{const s=b.s,dim=(S.subnet&&s.name!==S.subnet)||(S.res&&EP[S.res].subnet!==s.name);
  g+=`<g class="g" data-go="subnet:${s.name}"${dim?' opacity=".35"':''}><rect class="bx" x="${BX}" y="${b.y}" width="${BW}" height="${b.h}" rx="10" fill="#14203c" stroke="${S.subnet===s.name?'#4cc9f0':'#33477f'}" stroke-width="${S.subnet===s.name?2.4:1.3}"/>${T_(BX+14,b.y+24,s.name,{a:'start',b:1,z:15})}${T_(BX+14+s.name.length*8.6+10,b.y+24,s.cidr,{a:'start',z:12,c:'#8e9bb8'})}`;
  let cx=BX+BW-12;const chip=(t,c)=>{const w=t.length*6.4+14;g+=`<rect x="${cx-w}" y="${b.y+10}" width="${w}" height="18" rx="9" fill="${c}"/>${T_(cx-w/2,b.y+23,t,{z:11,c:'#04101a',b:1})}`;cx-=w+6};
  if(s.nsg)chip(s.nsg,'#fb923c');if(s.rt)chip(s.rt,(RT.tables[s.rt]||[]).some(r=>r.nh==='None'||r.nh==='Internet')?'#ff4d6d':'#b388ff');
  let yy=b.y+48;
  if(L.routes){const ur=(RT.tables[s.rt]||[]);const bad=ur.find(r=>r.nh==='None'||r.nh==='Internet'),d=ur.find(r=>r.nh==='VirtualAppliance');
   g+=T_(BX+14,yy-2,bad?`${bad.nh==='None'?'Blackhole':'Bypass'}: UDR ${bad.prefix} → ${bad.nh}`:d?`UDR ${d.prefix} → ${d.nhName}  (${ur.length} UDR, ${RT.hybridAdv.length} learned)`:'System routes only',{a:'start',z:11,c:bad?'#ff8fa3':'#c9b3ff'});yy+=20}
  if(b.nh){NSG[s.nsg].rules.slice().sort((p,q)=>(p.dir>q.dir?-1:p.dir<q.dir?1:0)||p.p-q.p).forEach(r=>{g+=T_(BX+14,yy+8,`${r.dir.toUpperCase()} ${r.p}  ${r.n}   ${r.src} → ${r.dst}  ${r.proto}/${r.port}`,{a:'start',z:10,c:r.act==='Allow'?'#7ee2b8':'#ff8fa3'})+`<text x="${BX+BW-14}" y="${yy+8}" fill="${r.act==='Allow'?'#7ee2b8':'#ff8fa3'}" font-size="10" text-anchor="end">${r.act}</text>`;yy+=15});yy+=8}
  b.rs.forEach((r,i)=>{const cy=yy+17+i*34,sel=S.res===r.id,rd=S.res&&!sel;rowY[r.id]=cy;
   g+=`<g class="g" data-go="res:${r.id}"${rd?' opacity=".4"':''}><rect class="bx" x="${BX+10}" y="${cy-14}" width="${BW-20}" height="28" rx="6" fill="#1b2b52" stroke="${sel?'#4cc9f0':'#2f4377'}" stroke-width="${sel?2:1}"/><circle cx="${BX+26}" cy="${cy}" r="5" fill="${EP[r.id].kind==='azure'?'#4cc9f0':'#8e9bb8'}"/>${T_(BX+38,cy+4,r.name,{a:'start',z:12,b:1})}${T_(BX+BW-24,cy+4,r.ip+' · '+r.type,{a:'end',z:11,c:'#8e9bb8'})}`;
   if(L.asg)r.asgs.forEach((a,j)=>{g+=`<rect x="${BX+300+j*86}" y="${cy-8}" width="80" height="16" rx="8" fill="${ASGC(a)}"/>${T_(BX+340+j*86,cy+4,a,{z:10,c:'#04101a',b:1})}`});
   g+='</g>'});
  if(!b.rs.length)g+=T_(BX+14,yy+22,'No monitored resources',{a:'start',z:11,c:'#8e9bb8'});
  g+='</g>'});
 // flows
 const fl=[];vis.forEach(r=>{r.o.forEach(f=>fl.push({r,f,d:'o'}));r.i.forEach(f=>fl.push({r,f,d:'i'}))});
 const show=fl.filter(x=>flowShown(x.f.k));
 const lp=[...new Set(show.filter(x=>x.d==='i').map(x=>x.f.peer))],rp=[...new Set(show.filter(x=>x.d==='o').map(x=>x.f.peer))];
 const fwn=[];if(L.routes){sbs.forEach(s=>(RT.tables[s.rt]||[]).forEach(r=>{if(r.nh==='VirtualAppliance'){const f=SEC.fws.find(q=>q.ip===r.nhIp);if(f&&!fwn.includes(f.id))fwn.push(f.id)}}))}
 const place=(arr,x)=>{const m={},st=(H-170)/Math.max(arr.length,1);arr.forEach((p,i)=>m[p]={x,y:130+st*i+st/2});return m};
 const LP=place(lp,40),RP=place([...rp,...fwn.map(f=>'fw:'+f)],1120);
 const peerBox=(m,w,sideLeft)=>Object.entries(m).forEach(([id,p])=>{const fw=id.startsWith('fw:'),e=fw?null:EP[id],nm=fw?FW[id.slice(3)].name:e.name,sb=fw?FW[id.slice(3)].vendor:`${e.ip} · ${e.kind==='azure'?VN[e.vnet].name:e.kind==='onprem'?SITE[e.site].name:'Internet'}`;
  g+=`<g class="g" data-go="${fw?'node:'+FW[id.slice(3)].node:'res:'+id}"><rect class="bx" x="${p.x}" y="${p.y-26}" width="240" height="52" rx="9" fill="#162240" stroke="${fw?'#b388ff':'#2c3d6b'}"/>${T_(p.x+12,p.y-4,nm,{a:'start',b:1,z:13})}${T_(p.x+12,p.y+14,sb,{a:'start',z:10,c:'#8e9bb8'})}</g>`});
 peerBox(LP,240,1);peerBox(RP,240,0);
 g+=T_(160,100,'Ingress from',{c:'#8e9bb8',z:12})+T_(1240,100,'Egress to',{c:'#8e9bb8',z:12});
 const bez=(x1,y1,x2,y2)=>{const o=[];for(let t=0;t<=1.001;t+=.05){const u=1-t;o.push({x:u**3*x1+3*u*u*t*(x1+110)+3*u*t*t*(x2-110)+t**3*x2,y:u**3*y1+3*u*u*t*y1+3*u*t*t*y2+t**3*y2})}return o};
 show.forEach(({r,f,d})=>{const ry=rowY[r.id];if(ry==null)return;
  const tr=d==='o'?trace(r.id,f.peer,f.port,f.tp):trace(f.peer,r.id,f.port,f.tp);
  const pe=(d==='i'?LP:RP)[f.peer];if(!pe)return;
  const pts=d==='i'?bez(pe.x+240,pe.y,BX+14,ry):bez(BX+BW-14,ry,pe.x,pe.y);
  const col=PR[f.k].c,wd=Math.max(1.6,Math.min(5,f.mbps/70+1.5)),n=Math.max(1,Math.min(5,Math.round(f.mbps/90)+1));
  g+=`<polyline points="${pts.map(p=>p.x+','+p.y).join(' ')}" fill="none" stroke="${tr.ok?col:'#ff4d6d'}" stroke-width="${wd}" opacity=".35" ${tr.ok?'':'stroke-dasharray="6 5"'}/>`;
  const dirOut=d==='o';
  if(!tr.ok){const sf=.5;const dp=dirOut?pts:pts;addDots(dp,f.k,2,{stop:sf,sp:60});lbl+=blockMark(dp,sf,`${tr.H[tr.block].title}`)}
  else{addDots(pts,f.k,n,{flick:tr.warn});const m=stopPoint(pts,.5);lbl+=`<g>${T_(m.x,m.y-7,`${f.port}/${f.tp} · ${f.mbps} Mbps${tr.warn?' ⚠':''}`,{z:10,c:col})}</g>`}
  if(f.dnsFail)addDots(pts,'DNSFAIL',1,{stop:.65,sp:50})});
 fwn.forEach(id=>{const p=RP['fw:'+id];bx.forEach(b=>{if((RT.tables[b.s.rt]||[]).some(r=>r.nh==='VirtualAppliance'&&r.nhIp===FW[id].ip)){const x1=BX+BW,y1=b.y+18,pts=bez(x1,y1,p.x,p.y);g+=`<polyline class="mv" points="${pts.map(q=>q.x+','+q.y).join(' ')}" fill="none" stroke="#b388ff" stroke-width="2" stroke-dasharray="6 5"/>`}})});
 svg.innerHTML=g+lbl+'<g id="dots"></g>';bindDots()}

// ---------- animation ----------
function bindDots(){const layer=$('#dots');DOTS.forEach(d=>{const P=PR[d.k]||PR.HTTPS;d.els=[];for(let i=3;i>=0;i--){const u=document.createElementNS(NS,'path');u.setAttribute('d',SH[P.s]);u.setAttribute('fill',P.c);u.setAttribute('fill-rule','evenodd');if(i===0){u.setAttribute('stroke','#0a0f1d');u.setAttribute('stroke-width','.8')}layer.appendChild(u);d.els[i]=u}})}
function posAt(d,s){const L=d.len*d.stop;s=((s%L)+L)%L;let i=1;while(i<d.c.length-1&&d.c[i]<s)i++;const f=(s-d.c[i-1])/((d.c[i]-d.c[i-1])||1),a=d.pts[i-1],b=d.pts[i];return[a.x+(b.x-a.x)*f,a.y+(b.y-a.y)*f,s]}
function frame(now){requestAnimationFrame(frame);if(paused)return;const t=now/1000;
 for(const d of DOTS){const L=d.len*d.stop;if(L<=0||!d.els)continue;const base=t*d.sp+d.off,s0=((base%L)+L)%L;
  for(let k=0;k<4;k++){const[x,y,s]=posAt(d,base-k*7);const sc=d.size*(k?1-k*.2:1+.15*Math.sin(t*6+d.off));const el=d.els[k];
   el.setAttribute('transform',`translate(${x} ${y}) scale(${sc})`);
   let o=d.flick?(Math.sin(t*8+d.off)>-.25?1:.12):(d.stop<1?Math.max(.1,Math.min(1,(L-s)/30+.2)):1);
   if(k){o=(s0<k*7)?0:o*(.5-k*.12)}el.style.opacity=o}}}
requestAnimationFrame(frame);

// ---------- panel ----------
const pill=(t,c)=>`<span class="pill" style="background:${c}">${t}</span>`;
const RC={allow:'#3ddc97',deny:'#ff4d6d',warn:'#ffb020',info:'#8e9bb8'};
const tbl=(h,rows)=>`<table><tr>${h.map(x=>`<th>${x}</th>`).join('')}</tr>${rows.join('')}</table>`;
const subName=id=>T.subs.find(s=>s.id===id).name;
function ruleRows(rs,dirs){return rs.slice().sort((a,b)=>(a.dir>b.dir?-1:1)||a.p-b.p).map(r=>`<tr><td>${r.dir.toUpperCase()} ${r.p}</td><td>${esc(r.n)}<br><span class="mu">${esc(r.src)} → ${esc(r.dst)} · ${r.proto}/${r.port}</span></td><td>${pill(r.act,r.act==='Allow'?'#3ddc97':'#ff4d6d')}</td></tr>`)}
function flowRows(r){const rows=[];[['i',r.i],['o',r.o]].forEach(([d,a])=>a.forEach(f=>{const tr=d==='o'?trace(r.id,f.peer,f.port,f.tp):trace(f.peer,r.id,f.port,f.tp);
 rows.push(`<tr data-go="trace:${d==='o'?r.id:f.peer}|${d==='o'?f.peer:r.id}|${f.port}|${f.tp}"><td>${d==='i'?'← in':'→ out'}</td><td>${esc(EP[f.peer].name)}<br><span class="mu">${f.tp} ${f.port} · ${f.mbps} Mbps</span></td><td>${tr.ok?pill(tr.warn?'warn':'ok',tr.warn?'#ffb020':'#3ddc97'):pill('blocked','#ff4d6d')}${tr.ok?'':`<br><span class="bad">${esc(tr.H[tr.block].title)}</span>`}${f.dnsFail?`<br><span class="warn">DNS fail ${f.dnsFail}%</span>`:''}</td></tr>`)}));return rows}
function detailsTab(){
 if(S.node&&ING&&ingInfo[S.node])return ingInfo[S.node]()+blastCard(S.node);
 if(S.node)return nodeDetails(S.node)+blastCard(S.node);
 if(S.res){const r=EP[S.res],s=SN[r.subnet],v=VN[s.vnet];
  return `<h4>${esc(r.name)}</h4><div class="card">${r.type} · ${r.ip}<br><span class="mu">${s.name} · ${v.name} · ${subName(v.sub)} / ${v.rg}</span><br>ASG: ${r.asgs.map(a=>`<span class="chip">${a}</span>`).join('')||'<span class="mu">none</span>'}<br>NSG: ${s.nsg||'none'} · Route table: ${s.rt||'none'}<br>DNS: ${RECBY[r.id]?esc(RECBY[r.id].fqdn)+' '+({up:'✔ up',warn:'! warning',down:'✖ down'}[RECBY[r.id].state]):'no record'}</div><h4>Ingress and egress (click a row to trace it)</h4>${tbl(['Dir','Peer','Result'],flowRows(r))||''}`}
 if(S.subnet){const s=SN[S.subnet],v=VN[s.vnet],rs=RS.filter(r=>r.subnet===s.name);
  return `<h4>${s.name}</h4><div class="card">${s.cidr} · ${v.name}<br><span class="mu">${subName(v.sub)} / ${v.rg}</span><br>NSG: ${s.nsg||'none'} · Route table: ${s.rt||'none'}</div>
  <h4>Resources</h4>${rs.map(r=>`<div class="li" data-go="res:${r.id}">${esc(r.name)}<br><span class="mu">${r.ip} · ${r.asgs.join(', ')||'no ASG'}</span></div>`).join('')||'<span class="mu">None</span>'}
  <h4>NSG rules (priority order, defaults apply last)</h4>${s.nsg?tbl(['Pri','Rule','Action'],ruleRows(NSG[s.nsg].rules)):'<span class="mu">No NSG on this subnet</span>'}`}
 if(S.vnet){const v=VN[S.vnet];return `<h4>${v.name}</h4><div class="card">${v.cidr} · ${v.role}<br><span class="mu">${subName(v.sub)} / ${v.rg}</span><br>DNS: ${v.dns}<br>Peering: ${v.role==='spoke'?'hub-and-spoke with gateway transit':'hub (peered with all spokes)'}</div>
  <p><button data-go="detail:1">Detailed ingress and egress view</button></p><h4>Subnets</h4>${tbl(['Subnet','CIDR','NSG','Route table'],T.subnets.filter(s=>s.vnet===v.id).map(s=>`<tr data-go="subnet:${s.name}"><td>${s.name}</td><td>${s.cidr}</td><td>${s.nsg||'-'}</td><td>${s.rt||'-'}</td></tr>`))}`}
 if(LARGE&&S.sub)return subDetails();
 const bad=T.links.filter(l=>l.st!=='Healthy').length;
 return `<h4>${esc(T.tenant)}</h4><div class="card">${T.subs.length} subscriptions · ${T.vnets.length} VNets · ${T.subnets.length} subnets · ${RS.length} monitored resources<br>${ISS.length} open issues · ${T.links.length-bad}/${T.links.length} hybrid links healthy</div>
 ${LARGE?`<h4>Subscriptions</h4>`+tbl(['Subscription','VNets','Resources','Flags'],SUBSP.map(x=>{const st=subStats(x.id);return `<tr data-go="sub:${x.id}"><td>${esc(x.name)}</td><td>${st.vs.length}</td><td>${st.n}</td><td>${st.is+st.pv||'-'}</td></tr>`})):''}
 ${bypassCard()}
 <h4>How to use</h4><div class="card mu">Animated dots show traffic by protocol. Click a VNet or subnet (or use the filters above) to drill down, then click a resource to see its ingress and egress. Turn on Routing, DNS, NSG or ASG to see those layers. Use <b>Trace</b> to test a source and destination and see where a protocol is blocked.</div>
 <h4>Hybrid links</h4>${T.links.map(l=>`<div class="li" data-go="node:${l.id}">${pill(l.st,SC[l.st])} <b>${l.kind}</b><br><span class="mu">${esc(l.name)}</span></div>`).join('')}`}
function subStats(id){const vs=T.vnets.filter(v=>v.sub===id&&v.role==='spoke'),nodes=new Set(vs.map(v=>v.node));return{vs,n:RS.filter(r=>SN[r.subnet]&&VN[SN[r.subnet].vnet].sub===id).length,is:ISS.filter(i=>nodes.has(i.node)).length,pv:VIOL.filter(v=>nodes.has(v.node)).length}}
function subDetails(){const sb=T.subs.find(x=>x.id===S.sub),st=subStats(sb.id);
 return `<h4>${esc(sb.name)}</h4><div class="card">${st.vs.length} VNets · ${st.n} resources · ${st.is} issues · ${st.pv} standards violations</div><h4>VNets (click to expand)</h4>`+tbl(['VNet','CIDR','Subnets','Resources','Flags'],st.vs.map(v=>`<tr data-go="vnet:${v.id}"><td>${esc(v.name)}</td><td>${v.cidr}</td><td>${T.subnets.filter(x=>x.vnet===v.id).length}</td><td>${RS.filter(r=>SN[r.subnet]&&SN[r.subnet].vnet===v.id).length}</td><td>${ISS.filter(i=>i.node===v.node).length+VIOL.filter(q=>q.node===v.node).length||'-'}</td></tr>`))}
function nodeDetails(id){
 const f=SEC.fws.find(x=>x.node===id);
 if(f)return `<h4>${f.vendor} ${f.name}</h4><div class="card">IP ${f.ip}. Evaluation order: ${PAN?'NAT policy, then security policy (top down, first match)':'DNAT rules, then network rules, then application rules; first match wins inside each stage'}. Default action: deny.</div>${tbl(['Rule','Match','Action'],f.rules.slice().sort((a,b)=>KORD[a.kind]-KORD[b.kind]).map(r=>`<tr><td>${esc(r.n)}<br><span class="mu">${kindName(r.kind)} · ${esc(r.coll)}</span></td><td class="mu">${esc(r.src)} → ${esc(r.fqdn||r.dst)}<br>${r.proto}/${r.port}</td><td>${pill(r.act,r.act==='Allow'?'#3ddc97':'#ff4d6d')}</td></tr>`))}<p><button data-go="back:">Back</button></p>`;
 if(LINK[id]){const l=LINK[id];return `<h4>${l.kind}</h4><div class="card">${pill(l.st,SC[l.st])} ${esc(l.name)}</div><div class="card"><b>Where</b><br>${esc(l.where)}</div><div class="card"><b>What</b><br>${esc(l.what)}<br><span class="mu">Owner: ${esc(l.owner)}</span></div>${l.metrics.map(m=>`<div class="mu">• ${esc(m)}</div>`).join('')}<h4>Suggested fix</h4>${l.fix.map(x=>`<div>– ${esc(x)}</div>`).join('')}<h4>Query</h4><pre>${esc(l.query)}</pre><p><button data-go="back:">Back</button></p>`}
 if(SITE[id]){const s=SITE[id],l=LINK[s.link];return `<h4>${s.name}</h4><div class="card">${s.cidr} · connected by ${l.kind} (${pill(l.st,SC[l.st])}) · ${s.routing} routing</div><h4>Hosts</h4>${s.hosts.map(h=>`<div class="li" data-go="res:${h.id}">${esc(h.name)}<br><span class="mu">${h.ip}</span></div>`).join('')}<p><button data-go="back:">Back</button></p>`}
 const dn={dnsr:'DNS Private Resolver in the hub. Inbound endpoint 10.0.2.4 answers VNets that use it as custom DNS. The outbound endpoint forwards by domain rules. See the DNS tab.',zones:'Private DNS zones and the VNets they are linked to. See the DNS tab.',azdns:'Azure-provided DNS (168.63.129.16). Resolves names in linked private zones and recurses to the Internet.','dc1-ad':'On-premises AD-DNS (10.20.0.4) for corp.local.','dc1-ib':'On-premises Infoblox (10.20.5.10) for infra.corp. Used as custom DNS by vnet-dev.',internet:'Internet. Only agw-agc and vm-dev-web have public endpoints in this sample.'};
 if(dn[id])return `<h4>${ND[id].t}</h4><div class="card">${dn[id]}</div><p><button data-go="tab:dns">Open DNS tab</button> <button data-go="back:">Back</button></p>`;
 return `<h4>${id}</h4><p><button data-go="back:">Back</button></p>`}

// ================= operations: changes, time travel, what-if, blast radius, incident, palette =================
const vkey=x=>x.tr.ok?(x.tr.warn?'warn':'ok'):'blocked',VR={ok:0,warn:1,blocked:2};
const fkey=x=>x.s+'>'+x.d+':'+x.f.port;
function diffF(A,B){const m={};A.forEach(x=>m[fkey(x)]=x);return B.map(y=>{const x=m[fkey(y)];return x&&vkey(x)!==vkey(y)?{s:y.s,d:y.d,f:y.f,before:x,after:y,worse:VR[vkey(y)]>VR[vkey(x)]}:null}).filter(Boolean)}
const nodeOfNsg=id=>{const s=T.subnets.find(x=>x.nsg===id);return s?VN[s.vnet].node:'fw'};
const nodeOfRt=id=>{const s=T.subnets.find(x=>x.rt===id);return s?VN[s.vnet].node:'fw'};
// change log (Activity Log, pipelines, resource health), each with undo/redo so it can be replayed
const CHG=[];{let cid=0;const add=(kind,title,node,undo,redo,src,who)=>CHG.push({id:++cid,kind,title,node,undo,redo,on:true,src,who});
 const WHO=['j.rao@contoso.com','pipeline infra-net #482','m.sen@contoso.com','pipeline lz-spokes #219','a.khan@contoso.com','s.das@contoso.com'];let wi=0;const who=()=>WHO[wi++%WHO.length],srcOf=w=>w.startsWith('pipeline')?'Terraform pipeline':'Activity Log';
 T.links.filter(l=>l.st!=='Healthy').forEach(l=>{const o=l.st;add('health',`${l.kind} ${l.id==='er'?'BGP session (secondary)':'link'} changed to ${o}`,l.id,()=>{l.st='Healthy'},()=>{l.st=o},'Resource Health','platform')});
 Object.entries(RT.tables).forEach(([rt,rs])=>rs.forEach(r=>{
  if(r.prefix==='0.0.0.0/0'&&r.nh==='Internet'){const w=who();add('route',`Route 0.0.0.0/0 → Internet added to ${rt}`,nodeOfRt(rt),()=>{const i=rs.indexOf(r);if(i>=0)rs.splice(i,1)},()=>{if(!rs.includes(r))rs.push(r)},srcOf(w),w)}
  if(r.nh==='None'){const o={nh:r.nh,nhIp:r.nhIp,nhName:r.nhName},w=who();add('route',`Next hop of ${r.prefix} in ${rt} set to None (blackhole)`,nodeOfRt(rt),()=>{r.nh='VirtualAppliance';r.nhIp=FWV.ip;r.nhName=FWV.name},()=>Object.assign(r,o),srcOf(w),w)}}));
 FWV.rules.filter(r=>r.act==='Deny'&&r.kind!=='Default').forEach(r=>{const i0=FWV.rules.indexOf(r),w=who();add('fw',`${PAN?'Security policy':'Firewall rule'} "${r.n}" added`,'fw',()=>{const i=FWV.rules.indexOf(r);if(i>=0)FWV.rules.splice(i,1)},()=>{if(!FWV.rules.includes(r))FWV.rules.splice(Math.min(i0,FWV.rules.length),0,r)},srcOf(w),w)});
 SEC.nsgs.filter(n=>!n.nic).forEach(n=>n.rules.forEach(r=>{const open=r.dir==='in'&&r.act==='Allow'&&/^(\*|Internet|0\.0\.0\.0\/0)$/.test(r.src.trim())&&/(^|,)(22|3389|1433)(,|$)/.test(r.port),dn=r.act==='Deny'&&r.p<4000;
  if(open||dn){const w=who();add('nsg',`NSG rule "${r.n}" added to ${n.id}`,nodeOfNsg(n.id),()=>{const i=n.rules.indexOf(r);if(i>=0)n.rules.splice(i,1)},()=>{if(!n.rules.includes(r))n.rules.push(r)},srcOf(w),w)}}));
 Object.entries(RT.tables).forEach(([rt,rs])=>rs.filter(r=>r.note==='inspect-ingress').forEach(r=>{const w=who();add('route',`UDR ${r.prefix} → firewall added to ${rt} ("inspect ingress")`,nodeOfRt(rt),()=>{const i=rs.indexOf(r);if(i>=0)rs.splice(i,1)},()=>{if(!rs.includes(r))rs.push(r)},srcOf(w),w)}));
 if(ING){const a=ING.a2;add('waf',`WAF policy on ${a.name} switched to Detection mode`,'ing',()=>{a.waf='Prevention'},()=>{a.waf='Detection'},'Activity Log','m.sen@contoso.com')}
 T.vnets.filter(v=>v.peer&&v.peer.useRemoteGateways===false).forEach(v=>{const w=who();add('peer',`Peering ${v.name} → hub: "Use remote gateways" turned off`,v.node,()=>{v.peer.useRemoteGateways=true},()=>{v.peer.useRemoteGateways=false},srcOf(w),w)});
 CHG.splice(18);const MS=CHG.map((c,i)=>Math.round(7+i*109/Math.max(1,CHG.length-1)));CHG.forEach((c,i)=>{c.m=MS[i]});
 CHG.forEach(c=>{c.undo();const F=mkFlows(()=>true);c.redo();c.imp=diffF(F,ALLF);c.broke=c.imp.filter(x=>x.worse)})}
function setAt(at){wiDiscard(true);S.at=at;CHG.forEach(c=>{const want=c.m>=at;if(want!==c.on){want?c.redo():c.undo();c.on=want}});ALLF=mkFlows(()=>true);window.NM&&0}
function tlbar(){const W=120;$('#tl').innerHTML=`<button id="tlPlay">${S.play?'■ Stop':'▶ Replay 2 h'}</button><div class="tlt"><input id="tlR" type="range" min="0" max="${W}" step="1" value="${W-S.at}"><div class="tlm">`+CHG.map(c=>`<i data-go="chg:${c.id}" title="${esc(ago(c.m)+' · '+c.title)}" style="left:${(W-c.m)/W*100}%;background:${c.broke.length?'#ff4d6d':c.imp.length?'#ffb020':'#4cc9f0'}"></i>`).join('')+SI.events.filter(e=>e.m<=W).map(e=>`<b title="${esc(ago(e.m)+' · '+e.title)}" style="left:${(W-e.m)/W*100}%;background:${SEVC[e.sev]}"></b>`).join('')+`</div><div class="tla"><span>2 h ago</span><span>1 h ago</span><span>Now</span></div></div><span id="tls"></span>`;
 $('#tlR').oninput=e=>{setAt(W- +e.target.value);render()};
 $('#tlPlay').onclick=()=>{if(S.play){clearInterval(S.play);S.play=0;tlbar();return}let a=W;S.play=setInterval(()=>{a-=3;if(a<=0){a=0;clearInterval(S.play);S.play=0}setAt(a);$('#tlR').value=W-a;render();if(!S.play)tlbar()},260);tlbar()};tlStatus()}
function tlStatus(){const e=$('#tls');if(!e)return;const d=new Date(Date.now()-S.at*60000);e.innerHTML=S.at?`<b class="warn">Network as of ${d.toTimeString().slice(0,5)} (${S.at} min ago)</b> <button data-go="live:">Back to live</button>`:(S.wiOn?`<b class="warn">What-if preview on the map</b> <button data-go="wi-discard:">Discard</button>`:`<b style="color:#3ddc97">● Live</b>`);$('#cv').classList.toggle('past',!!S.at||!!S.wiOn)}
function impTbl(l){if(!l.length)return '<div class="card mu">No flow changes its result.</div>';const P=x=>x==='blocked'?pill('blocked','#ff4d6d'):x==='warn'?pill('warning','#ffb020'):pill('allowed','#3ddc97');
 return tbl(['From → To','Protocol','Before','After'],l.slice(0,60).map(x=>`<tr data-go="trace:${x.s}|${x.d}|${x.f.port}|${x.f.tp}"><td>${esc(EP[x.s].name)}<br><span class="mu">→ ${esc(EP[x.d].name)}</span></td><td>${x.f.tp}/${x.f.port}</td><td>${P(vkey(x.before))}</td><td>${P(vkey(x.after))}${!x.after.tr.ok?`<br><span class="mu">${esc(x.after.tr.H[x.after.tr.block].title)}</span>`:''}</td></tr>`))+(l.length>60?`<div class="mu">+${l.length-60} more</div>`:'')}
function chgTab(){const sel=CHG.find(c=>c.id===S.chg);let h='';
 if(sel)h+=`<h4>Impact of this change</h4><div class="card" style="border-color:${sel.broke.length?'#ff4d6d':'#24345f'}"><b>${esc(sel.title)}</b><br><span class="mu">${ago(sel.m)} · ${esc(sel.who)} · ${sel.src}</span><br>${sel.broke.length?`<span class="bad">${sel.broke.length} flows got worse right after it</span>`:sel.imp.length?`${sel.imp.length} flows changed`:'No flow changed its result'}</div>`+impTbl(sel.imp)+`<p><button data-go="wi-rb:${sel.id}">Simulate rollback</button> <button data-go="at:${sel.m+1}">Show the network just before it</button></p>`;
 h+=`<h4>Changes in the last 2 hours (${CHG.length})</h4><div class="card mu">From the Azure Activity Log, deployment pipelines and Resource Health. Impact is worked out by replaying every monitored flow with and without each change.</div>`;
 h+=CHG.slice().sort((a,b)=>a.m-b.m).map(c=>`<div class="li" data-go="chg:${c.id}" style="${c.id===S.chg?'border-color:#4cc9f0':''}">${c.broke.length?pill(c.broke.length+' flows broke','#ff4d6d'):c.imp.length?pill(c.imp.length+' changed','#ffb020'):pill('no impact','#3ddc97')} <b>${esc(c.title)}</b><br><span class="mu">${ago(c.m)} · ${esc(c.who)} · ${c.src}</span></div>`).join('');return h}
// what-if simulator
S.wiF={type:'nsg',nsg:(SEC.nsgs.find(n=>!n.nic)||{}).id,dir:'in',p:'150',n:'whatif-rule',src:'Internet',dst:'*',port:'443',proto:'TCP',act:'Allow',rt:Object.keys(RT.tables)[1]||'',prefix:'0.0.0.0/0',nh:'VirtualAppliance',kind:'Network',fqdn:'*.example.com',chg:''};
let WI=null;
function wiBuild(F){if(F.type==='nsg'){const r={p:+F.p,dir:F.dir,n:F.n,src:F.src,dst:F.dst,port:F.port,proto:F.proto,act:F.act},n=NSG[F.nsg];return{desc:`${F.act} ${F.dir==='in'?'inbound':'outbound'} ${F.proto}/${F.port} from ${F.src} to ${F.dst} in ${F.nsg} (priority ${F.p})`,apply:()=>n.rules.push(r),revert:()=>{const i=n.rules.indexOf(r);if(i>=0)n.rules.splice(i,1)},
  tf:`resource "azurerm_network_security_rule" "${F.n.replace(/\W/g,'_')}" {\n  name                        = "${F.n}"\n  priority                    = ${F.p}\n  direction                   = "${F.dir==='in'?'Inbound':'Outbound'}"\n  access                      = "${F.act}"\n  protocol                    = "${F.proto==='*'?'*':F.proto[0]+F.proto.slice(1).toLowerCase()}"\n  source_port_range           = "*"\n  destination_port_range      = "${F.port}"\n  source_address_prefix       = "${F.src}"\n  destination_address_prefix  = "${F.dst}"\n  network_security_group_name = "${F.nsg}"\n  resource_group_name         = var.network_rg\n}`}}
 if(F.type==='udr'){if(!RT.tables[F.rt])RT.tables[F.rt]=[];const rs=RT.tables[F.rt],r={prefix:F.prefix,nh:F.nh,nhIp:F.nh==='VirtualAppliance'?FWV.ip:undefined,nhName:F.nh==='VirtualAppliance'?FWV.name:F.nh==='VirtualNetworkGateway'?'hub gateway':F.nh};
  return{desc:`Route ${F.prefix} → ${F.nh}${F.nh==='VirtualAppliance'?' ('+FWV.name+')':''} in ${F.rt}`,apply:()=>rs.push(r),revert:()=>{const i=rs.indexOf(r);if(i>=0)rs.splice(i,1)},
  tf:`resource "azurerm_route" "whatif" {\n  name                   = "whatif-${F.prefix.replace(/[./]/g,'-')}"\n  route_table_name       = "${F.rt}"\n  resource_group_name    = var.network_rg\n  address_prefix         = "${F.prefix}"\n  next_hop_type          = "${F.nh}"${F.nh==='VirtualAppliance'?`\n  next_hop_in_ip_address = "${FWV.ip}"`:''}\n}`}}
 if(F.type==='fw'){const app=F.kind==='Application',r={n:F.n,kind:F.kind,coll:'what-if',src:F.src,dst:app?'Internet':F.dst,fqdn:app?F.fqdn:undefined,port:F.port,proto:F.proto,act:F.act};
  return{desc:`${F.act} ${kindName(F.kind)} "${F.n}": ${F.src} → ${app?F.fqdn:F.dst} ${F.proto}/${F.port} (top of its stage)`,apply:()=>FWV.rules.unshift(r),revert:()=>{const i=FWV.rules.indexOf(r);if(i>=0)FWV.rules.splice(i,1)},
  tf:PAN?`resource "panos_security_rule_group" "whatif" {\n  rule {\n    name                  = "${F.n}"\n    source_addresses      = ["${F.src}"]\n    destination_addresses = ["${app?'any':F.dst}"]\n    applications          = ["${app?'ssl':'any'}"]\n    services              = ["${F.proto.toLowerCase()}-${F.port}"]\n    action                = "${F.act==='Allow'?'allow':'deny'}"\n  }\n}`:`resource "azurerm_firewall_policy_rule_collection_group" "whatif" {\n  name               = "rcg-whatif"\n  firewall_policy_id = var.firewall_policy_id\n  priority           = 150\n  ${app?'application':'network'}_rule_collection {\n    name     = "whatif"\n    priority = 100\n    action   = "${F.act}"\n    rule {\n      name                  = "${F.n}"\n      source_addresses      = ["${F.src}"]\n      ${app?`destination_fqdns     = ["${F.fqdn}"]\n      protocols { type = "Https" port = ${F.port} }`:`destination_addresses = ["${F.dst}"]\n      destination_ports     = ["${F.port}"]\n      protocols             = ["${F.proto==='*'?'Any':F.proto}"]`}\n    }\n  }\n}`}}
 if(F.type==='rb'){const c=CHG.find(x=>x.id===+F.chg);if(!c||!c.on)return null;return{desc:`Roll back: ${c.title}`,apply:()=>{c.undo();c.on=false},revert:()=>{c.redo();c.on=true},tf:'# Roll back with the previous Terraform state or the Activity Log "redeploy" of the earlier version.'}}
 return null}
function wiRun(){const b=wiBuild(S.wiF);if(!b){S.wiRes={err:'Nothing to simulate. Pick a change that is still in place.'};return}const vb=evalPolicies().length;b.apply();const B=mkFlows(()=>true),va=evalPolicies().length;b.revert();S.wiRes={...b,imp:diffF(ALLF,B),vb,va}}
function wiDiscard(quiet){if(!S.wiOn)return;WI.revert();S.wiOn=false;WI=null;ALLF=mkFlows(()=>true);if(!quiet)render()}
function wiTab(){const F=S.wiF,o=(id,l,v)=>`<select data-wi="${id}">${l.map(x=>`<option value="${esc(x[0])}"${String(x[0])===String(v)?' selected':''}>${esc(x[1])}</option>`).join('')}</select>`,inp=(id,ph,w)=>`<input data-wi="${id}" value="${esc(F[id])}" placeholder="${ph}" style="${w?'width:'+w:'flex:1'}">`;
 let h=`<h4>What-if simulator</h4><div class="card mu">Draft a change and see every monitored flow it would break or fix, and the standards it would violate, before anyone deploys it. Nothing is changed in Azure.</div>
 <div class="row"><span class="mu" style="width:70px">Change</span>${o('type',[['nsg','Add an NSG rule'],['udr','Add a route (UDR)'],['fw','Add a '+(PAN?'Palo Alto policy':'firewall rule')],['rb','Roll back a recorded change']],F.type)}</div>`;
 if(F.type==='nsg')h+=`<div class="row">${o('nsg',SEC.nsgs.map(n=>[n.id,n.id]),F.nsg)}${o('dir',[['in','Inbound'],['out','Outbound']],F.dir)}${inp('p','Priority','70px')}</div><div class="row">${inp('n','Rule name')}${o('act',[['Allow','Allow'],['Deny','Deny']],F.act)}</div><div class="row">${inp('src','Source (CIDR, Internet, VirtualNetwork, asg-…)')}${inp('dst','Destination')}</div><div class="row">${inp('port','Ports, e.g. 443 or 22,3389')}${o('proto',[['TCP','TCP'],['UDP','UDP'],['*','Any']],F.proto)}</div>`;
 if(F.type==='udr')h+=`<div class="row">${o('rt',Object.keys(RT.tables).map(k=>[k,k]),F.rt)}${inp('prefix','Prefix, e.g. 0.0.0.0/0')}</div><div class="row">${o('nh',[['VirtualAppliance','Virtual appliance ('+FWV.name+')'],['Internet','Internet'],['VirtualNetworkGateway','Virtual network gateway'],['None','None (drop)']],F.nh)}</div>`;
 if(F.type==='fw')h+=`<div class="row">${inp('n','Rule name')}${o('kind',[['Network',kindName('Network')],['Application',kindName('Application')]],F.kind)}${o('act',[['Allow','Allow'],['Deny','Deny']],F.act)}</div><div class="row">${inp('src','Source CIDR')}${F.kind==='Application'?inp('fqdn','FQDNs, e.g. *.contoso.com'):inp('dst','Destination CIDR or Internet')}</div><div class="row">${inp('port','Ports')}${o('proto',[['TCP','TCP'],['UDP','UDP'],['*','Any']],F.proto)}</div>`;
 if(F.type==='rb')h+=`<div class="row">${o('chg',[['','Pick a change'],...CHG.filter(c=>c.on).map(c=>[c.id,ago(c.m)+' · '+c.title])],F.chg)}</div>`;
 h+=`<div class="row"><button id="wiGo" class="on">Simulate</button>${S.wiOn?'<button data-go="wi-discard:">Discard preview</button>':''}</div>`;
 const R=S.wiRes;if(R){if(R.err)h+=`<div class="card bad">${esc(R.err)}</div>`;else{const br=R.imp.filter(x=>x.worse).length,fx=R.imp.length-br;
  h+=`<div class="card" style="border-color:${br?'#ff4d6d':'#3ddc97'}"><b>${esc(R.desc)}</b><br>${br?`<span class="bad">${br} flows would break or get warnings</span>`:'No flow would break'} · ${fx?`<span style="color:#3ddc97">${fx} would be fixed</span>`:'none fixed'}<br>Standards violations: ${R.vb} → <b class="${R.va>R.vb?'bad':''}">${R.va}</b></div>`+impTbl(R.imp)+`<p>${S.wiOn?'':'<button id="wiPrev">Preview on the map</button>'} <button id="wiCopy">Copy Terraform</button></p><pre>${esc(R.tf)}</pre>`}}
 return h}
function wiHandlers(){document.querySelectorAll('[data-wi]').forEach(e=>{e.onchange=e.oninput=()=>{S.wiF[e.dataset.wi]=e.value;if(e.tagName==='SELECT'&&(e.dataset.wi==='type'||e.dataset.wi==='kind')){S.wiRes=null;panel()}}});
 $('#wiGo').onclick=()=>{wiRun();panel()};const pv=$('#wiPrev');if(pv)pv.onclick=()=>{const b=wiBuild(S.wiF);if(!b)return;if(S.at){setAt(0);tlbar()}b.apply();WI=b;S.wiOn=true;ALLF=mkFlows(()=>true);render()};
 const cp=$('#wiCopy');if(cp)cp.onclick=()=>{try{navigator.clipboard.writeText(S.wiRes.tf).catch(()=>{})}catch(e){}cp.textContent='Copied'}}
// blast radius
function blastSet(id){return new Set(ALLF.filter(x=>x.tr.P.includes(id)||x.tr.H.some(h=>h.node===id)))}
function blastCard(id){const B=[...blastSet(id)];if(!B.length)return '';const rs=new Set(),rg={},sb=new Set();B.forEach(x=>[x.s,x.d].forEach(i=>{const e=EP[i];if(e&&e.kind==='azure'){rs.add(i);const v=VN[e.vnet];rg[v.rg]=(rg[v.rg]||0)+1;sb.add(v.sub)}}));const mb=Math.round(B.reduce((a,x)=>a+(x.f.mbps||0),0));
 return `<h4>Blast radius</h4><div class="card" style="border-color:#b388ff">If this fails or is misconfigured: <b>${B.length} flows</b> (${mb} Mbps), <b>${rs.size} resources</b> in ${Object.keys(rg).length} resource groups and ${sb.size} subscriptions are affected.<br><span class="mu">Most affected: ${Object.entries(rg).sort((a,b)=>b[1]-a[1]).slice(0,5).map(([k,v])=>esc(k)+' ('+v+')').join(', ')}</span></div><p>${S.blast===id?'<button data-go="unblast:">Clear highlight</button>':`<button data-go="blast:${id}">Highlight these flows on the map</button>`}</p>`}
// incident mode
function health(){const n=ALLF.length||1,b=ALLF.filter(x=>!x.tr.ok).length,w=ALLF.filter(x=>x.tr.ok&&x.tr.warn).length,dl=T.links.filter(l=>l.st==='Degraded').length,dn=T.links.filter(l=>l.st==='Down').length;return Math.max(0,Math.min(100,Math.round(100-100*(b+.3*w)/n*4-4*dl-15*dn)))}
function incTab(){const bad=ALLF.filter(x=>!x.tr.ok),wr=ALLF.filter(x=>x.tr.ok&&x.tr.warn),lk=T.links.filter(l=>l.st!=='Healthy'),hs=health(),hc=hs>=80?'#3ddc97':hs>=60?'#ffb020':'#ff4d6d';
 const rg={};[...bad,...wr].forEach(x=>[x.s,x.d].forEach(i=>{const e=EP[i];if(e&&e.kind==='azure'){const k=VN[e.vnet].rg;rg[k]=rg[k]||{b:0,w:0};rg[k][x.tr.ok?'w':'b']++}}));
 const cause=CHG.filter(c=>c.on&&c.imp.length).sort((a,b)=>b.broke.length-a.broke.length||a.m-b.m);
 let h=`<h4>Incident mode</h4><div class="card" style="border-color:${hc}"><span style="font-size:30px;font-weight:700;color:${hc}">${hs}</span> <span class="mu">network health score</span><br><span class="bad">${bad.length} blocked</span> · <span class="warn">${wr.length} with warnings</span> · ${lk.length} hybrid links not healthy · ${SI.events.filter(e=>e.sev==='Critical'||e.sev==='High').length} SIEM high/critical<br><span class="mu">The map now shows only failing and warning flows.</span></div>`;
 h+=`<h4>Likely causes (changes correlated with failures)</h4>`+(cause.length?cause.slice(0,6).map(c=>`<div class="li" data-go="chg:${c.id}">${pill(c.broke.length+' broke','#ff4d6d')} <b>${esc(c.title)}</b><br><span class="mu">${ago(c.m)} · ${esc(c.who)}</span></div>`).join(''):'<div class="card mu">No recorded change explains the failures. Check hybrid links and SIEM.</div>');
 h+=`<h4>Affected applications (resource groups)</h4>`+tbl(['Resource group','Blocked','Warnings'],Object.entries(rg).sort((a,b)=>b[1].b-a[1].b||b[1].w-a[1].w).slice(0,12).map(([k,v])=>`<tr data-go="rg:${k}"><td>${esc(k)}</td><td>${v.b||'-'}</td><td>${v.w||'-'}</td></tr>`));
 h+=`<h4>Hybrid links</h4>`+lk.map(l=>`<div class="li" data-go="node:${l.id}">${pill(l.st,SC[l.st])} ${esc(l.name)}</div>`).join('');
 h+=`<p><button id="incCopy" class="on">Copy incident brief</button> <button data-go="incident:">Exit incident mode</button></p>`;return h}
function incBrief(){const bad=ALLF.filter(x=>!x.tr.ok),cause=CHG.filter(c=>c.on&&c.broke.length).sort((a,b)=>b.broke.length-a.broke.length);
 return `Azure network incident brief (${new Date().toISOString().slice(0,16).replace('T',' ')} UTC)\nTenant: ${T.tenant}\nHealth score: ${health()}\nBlocked flows: ${bad.length}\n`+bad.slice(0,10).map(x=>`- ${EP[x.s].name} -> ${EP[x.d].name} ${x.f.tp}/${x.f.port}: blocked at ${x.tr.H[x.tr.block].title}. Owner: ${plain(x.tr).own}`).join('\n')+`\nLikely causes:\n`+(cause.slice(0,5).map(c=>`- ${ago(c.m)}: ${c.title} (${c.who}); ${c.broke.length} flows affected`).join('\n')||'- none recorded')+`\nHybrid links: `+T.links.map(l=>l.kind+' '+l.st).join(', ')}
// command palette
let PAL=null;function palItems(){if(PAL)return PAL;PAL=[...VIEWS.map(v=>({t:'Saved view',n:v.name,go:'view:'+v.name})),{t:'Action',n:'Save current view… (type: save My view)',go:''},{t:'Action',n:'Applications',go:'tab:apps'},...APPS.map(a=>({t:'Application',n:a.name,go:'app:'+a.id})),{t:'Action',n:'Incident mode',go:'incident:'},{t:'Action',n:'What-if simulator',go:'tab:whatif'},{t:'Action',n:'Changes in the last 2 hours',go:'tab:changes'},{t:'Action',n:'Back to live',go:'live:'},{t:'Action',n:'Path analyzer (trace)',go:'tab:trace'},
 ...T.subs.map(s=>({t:'Subscription',n:s.name,go:'sub:'+s.id})),...[...new Set(T.vnets.map(v=>v.rg))].map(r=>({t:'Resource group',n:r,go:'rg:'+r})),...T.vnets.map(v=>({t:'VNet',n:v.name,s:v.cidr,go:'vnet:'+v.id})),...T.subnets.map(s=>({t:'Subnet',n:s.name,s:s.cidr,go:'subnet:'+s.name})),...RS.map(r=>({t:r.type,n:r.name,s:r.ip,go:'res:'+r.id})),...SEC.nsgs.map(n=>({t:'NSG',n:n.id,go:'nsg:'+n.id}))];return PAL}
let palI=0;function palList(){const q=$('#cq').value.trim(),sv=q.match(/^save\s+(.+)$/i),vc=q.match(/^view:(\S+)$/i),m=q.match(/^trace\s+(.+?)\s+(?:to|->)\s+(.+?)(?:\s+(\d+))?$/i);let L=[];
 if(m){const f=x=>Object.values(EP).find(e=>e.name.toLowerCase().includes(x.toLowerCase())||e.ip===x),a=f(m[1]),b=f(m[2]),pt=+(m[3]||443),pp=PP.find(p=>p[1]===pt)||['TCP '+pt,pt,'TCP'];if(a&&b)L.push({t:'Trace',n:`${a.name} → ${b.name} ${pp[2]}/${pt}`,go:`trace:${a.id}|${b.id}|${pt}|${pp[2]}`})}
 if(sv)L.push({t:'Save view',n:`Save the current view as "${sv[1]}"`,go:'saveview:'+sv[1]});if(vc&&decodeView(vc[1]))L.push({t:'Open view',n:'Open the shared view code',go:'viewcode:'+vc[1]});
 const ql=q.toLowerCase();L=L.concat(palItems().filter(x=>!ql||x.n.toLowerCase().includes(ql)||(x.s||'').includes(ql)).slice(0,40));palI=Math.min(palI,Math.max(0,L.length-1));
 $('#cl').innerHTML=L.map((x,i)=>`<div class="ci${i===palI?' on':''}" data-pal="${esc(x.go)}"><span>${esc(x.n)}</span><span class="mu">${esc(x.t)}${x.s?' · '+esc(x.s):''}</span></div>`).join('')||'<div class="mu" style="padding:10px">No match. Try a name, an IP, or "trace vm-a to sql-b 1433".</div>'}
function palOpen(){$('#cmdk').hidden=false;$('#cq').value='';palI=0;palList();$('#cq').focus()}
function palGo(g){if(g===''&&!$('#cmdk').hidden&&document.activeElement===$('#cq')&&$('#cq').value===''){$('#cq').value='save ';palList();return}$('#cmdk').hidden=true;if(g)go(g)}
// ================= round 2: applications, roles, saved views =================
// --- auto-discovered applications (flow graph clustering) ---
const SHARED_SUB=/connectivity|identity|management|shared/i;
const isShared=id=>{const e=EP[id];if(!e||e.kind!=='azure')return true;if(/Firewall|DNS Private Resolver/.test(e.type||''))return true;return SHARED_SUB.test(subName(VN[e.vnet].sub))};
const TIER=e=>e.kind==='internet'||e.kind==='onprem'?0:/Gateway|API Management/i.test(e.type||'')?1:/endpoint|SQL|PostgreSQL|Storage|Cosmos/i.test(e.type||'')||/db|sql/i.test(e.name)&&e.type==='VM'?3:2;
const TIERN=['External','Ingress','Compute','Data','Shared services'];
const APPS=(()=>{const adj={};const link=(a,b)=>{(adj[a]=adj[a]||new Set()).add(b);(adj[b]=adj[b]||new Set()).add(a)};
 RS.forEach(r=>r.o.forEach(f=>{if(!isShared(r.id)&&!isShared(f.peer))link(r.id,f.peer)}));
 const seen=new Set(),out=[];Object.keys(adj).forEach(s=>{if(seen.has(s))return;const c=[],q=[s];seen.add(s);while(q.length){const x=q.pop();c.push(x);adj[x].forEach(y=>{if(!seen.has(y)){seen.add(y);q.push(y)}})}if(c.length>=2)out.push(c)});
 const code=v=>VN[v].name.replace(/^(legacy-)?vnet-/,'').replace(/-[a-z]+\d*$/,'');
 return out.map((m,i)=>{const vs=[...new Set(m.map(x=>EP[x].vnet))],sb=[...new Set(vs.map(v=>VN[v].sub))],rgs=[...new Set(vs.map(v=>VN[v].rg))];
  const types=[...new Set(m.map(x=>EP[x].type))];const nm=(LARGE?subName(sb[0]).replace(/^(Prod|Nonprod)-/,'')+' '+vs.map(code).join('+'):rgs[0].replace(/^rg-/,''));
  return{id:'app'+(i+1),name:nm,members:m,vnets:vs,subs:sb,rgs,types}}).sort((a,b)=>b.members.length-a.members.length)})();
const APPOF={};APPS.forEach(a=>a.members.forEach(m=>APPOF[m]=a.id));
function appFlows(a){const M=new Set(a.members);return ALLF.filter(x=>M.has(x.s)||M.has(x.d))}
function appHealth(a){const f=appFlows(a),b=f.filter(x=>!x.tr.ok).length,w=f.filter(x=>x.tr.ok&&x.tr.warn).length,ok=f.length-b-w;return{f,b,w,slo:f.length?Math.round(1000*(ok+w)/f.length)/10:100,st:b?'Down':w?'Degraded':'Healthy'}}
function appsTab(){const sel=APPS.find(a=>a.id===S.app);
 if(sel){const H=appHealth(sel),deps=[...new Set(H.f.flatMap(x=>[x.s,x.d]).filter(i=>!sel.members.includes(i)))];
  return `<p><button data-go="app:">← All applications</button></p><h4>${esc(sel.name)}</h4><div class="card" style="border-color:${SC[H.st]}">${pill(H.st,SC[H.st])} <b>${H.slo}%</b> <span class="mu">of flows succeed (target 99.9%)</span><br>${sel.members.length} resources · ${sel.vnets.length} VNet${sel.vnets.length>1?'s':''} · ${esc(sel.rgs.join(', '))}<br>${H.b?`<span class="bad">${H.b} blocked</span> · `:''}${H.w?`<span class="warn">${H.w} with warnings</span> · `:''}${H.f.length} flows<br><span class="mu">Discovered automatically from observed flows. The map shows the application by tier: external, ingress, compute, data, shared services.</span></div>`
  +`<h4>Depends on (${deps.length})</h4>`+deps.map(i=>`<div class="li" data-go="appres:${i}">${esc(EP[i].name)} <span class="mu">${esc(EP[i].type||EP[i].kind)}</span></div>`).join('')
  +`<h4>Flows</h4>`+tbl(['From → To','Protocol','Result'],H.f.sort((a,b)=>VR[vkey(b)]-VR[vkey(a)]).map(x=>`<tr data-go="trace:${x.s}|${x.d}|${x.f.port}|${x.f.tp}"><td>${esc(EP[x.s].name)}<br><span class="mu">→ ${esc(EP[x.d].name)}</span></td><td>${x.f.tp}/${x.f.port}</td><td>${x.tr.ok?pill(x.tr.warn?'warning':'allowed',x.tr.warn?'#ffb020':'#3ddc97'):pill('blocked','#ff4d6d')+`<br><span class="mu">${esc(x.tr.H[x.tr.block].title)}</span>`}</td></tr>`))}
 const L=APPS.map(a=>({a,h:appHealth(a)})).sort((x,y)=>(y.h.b-x.h.b)||(y.h.w-x.h.w)||(y.a.members.length-x.a.members.length));
 return `<h4>Applications (${APPS.length})</h4><div class="card mu">Grouped automatically from observed traffic between resources. Shared services (DNS, identity, management, firewall) are listed as dependencies, not as members. Click an application for its map.</div>`+
  tbl(['Application','Res','Success','Status'],L.map(({a,h})=>`<tr data-go="app:${a.id}"><td>${esc(a.name)}<br><span class="mu">${esc(a.types.slice(0,3).join(', '))}</span></td><td>${a.members.length}</td><td>${h.slo}%</td><td>${pill(h.st,SC[h.st])}</td></tr>`))}
function appView(){const a=APPS.find(x=>x.id===S.app);DOTS=[];const H=appHealth(a),ids=[...new Set([...a.members,...H.f.flatMap(x=>[x.s,x.d])])];
 const col=i=>a.members.includes(i)?TIER(EP[i]):(EP[i].kind==='azure'?4:0),cols=[[],[],[],[],[]];ids.forEach(i=>cols[col(i)].push(i));
 const X=[110,380,660,940,1250],rowH=58,H0=Math.max(...cols.map(c=>c.length))*rowH+160,P={};
 cols.forEach((c,ci)=>c.forEach((i,j)=>{P[i]={x:X[ci],y:120+j*rowH+(H0-160-c.length*rowH)/2,w:220,h:44}}));
 const VH=Math.max(820,H0);svg.setAttribute('viewBox','0 0 1400 '+VH);LH=VH;
 let g=DEFS+T_(700,40,`${a.name}: application map`,{z:18,b:1})+T_(700,62,`${H.slo}% of flows succeed · ${a.members.length} resources · discovered from traffic`,{z:12,c:'#8e9bb8'});
 TIERN.forEach((t,ci)=>{if(cols[ci].length)g+=T_(X[ci],100,t,{z:12,c:'#8e9bb8'})});
 let lbl='';H.f.forEach(x=>{const A=P[x.s],B=P[x.d];if(!A||!B)return;const fwd=x.tr.P.includes('fw'),c=x.tr.ok?(x.tr.warn?'#ffb020':'#3ddc97'):'#ff4d6d';
  const a1={x:A.x+(B.x>=A.x?A.w/2:-A.w/2),y:A.y},b1={x:B.x+(B.x>=A.x?-B.w/2:B.w/2),y:B.y},mx=(a1.x+b1.x)/2,pts=[a1,{x:mx,y:a1.y},{x:mx,y:b1.y},b1];
  g+=`<polyline points="${pts.map(p=>p.x+','+p.y).join(' ')}" fill="none" stroke="${c}" stroke-width="2" opacity=".55"/>`;
  if(fwd){g+=`<rect x="${mx-16}" y="${(a1.y+b1.y)/2-8}" width="32" height="16" rx="5" fill="#2a1408" stroke="#ff9a5c"/>${T_(mx,(a1.y+b1.y)/2+4,'FW',{z:9,c:'#ff9a5c',b:1})}`}
  if(!flowShown(x.f.k))return;if(!x.tr.ok){const stop=.5;lbl+=blockMark(pts,stop,x.tr.H[x.tr.block].title);addDots(pts,x.f.k,2,{stop})}else addDots(pts,x.f.k,Math.max(1,Math.min(4,Math.round((x.f.mbps||10)/40)+1)))});
 Object.entries(P).forEach(([i,p])=>{const e=EP[i],m=a.members.includes(i),bad=H.f.some(x=>!x.tr.ok&&(x.s===i||x.d===i)),sel=S.res===i;
  g+=`<g class="g" data-go="appres:${i}"><rect class="bx" x="${p.x-p.w/2}" y="${p.y-p.h/2}" width="${p.w}" height="${p.h}" rx="10" fill="${m?'url(#bxg)':'#0b1226'}" stroke="${sel?'#4cc9f0':bad?'#ff4d6d':m?'#2f4b8f':'#33405f'}" stroke-width="${sel?2.5:1.5}" ${m?'':'stroke-dasharray="4 3"'}/>${T_(p.x-p.w/2+10,p.y-3,e.name.length>30?e.name.slice(0,29)+'…':e.name,{a:'start',z:11,b:1})}${T_(p.x-p.w/2+10,p.y+13,`${e.type||e.kind} · ${e.ip||''}`,{a:'start',z:9,c:'#8e9bb8'})}</g>`});
 g+=lbl+`<g class="g" data-go="app:"><rect x="20" y="20" width="150" height="30" rx="8" fill="#0d1630" stroke="#2f4b8f"/>${T_(95,40,'← Back to topology',{z:12})}</g>`;svg.innerHTML=g+'<g id="dots"></g>';bindDots()}
// --- roles ---
const ROLES={wall:'NOC wall screen',l1:'NOC support (L1)',l2:'Network engineer (L2/L3)',arch:'Cloud architect',sec:'Security analyst'};
const roleOf=s=>/wall/i.test(s)?'wall':/L2|engineer/i.test(s)?'l2':/architect/i.test(s)?'arch':/security/i.test(s)?'sec':'l1';
function setRole(r,quiet){S.role=r;if(!quiet){S.app='';S.res='';S.node='';S.blast='';S.incident=false;$('#incBtn').classList.remove('on')}if(r==='wall'){S.app='';S.vnet=S.subnet=S.res='';S.detail=false}document.body.classList.toggle('wall',r==='wall');const L=S.layers;Object.keys(L).forEach(k=>L[k]=k==='traffic');
 if(r==='l2'){L.routes=true;S.tab='trace'}else if(r==='arch'){L.routes=true;L.dns=true;S.tab='policies'}else if(r==='sec'){L.nsg=true;L.siem=true;S.tab='siem'}else S.tab='details';
 $('#roleSel').value=r;if(!quiet)render()}
function wallBox(){const b=$('#wallbox');if(!b)return;if(S.role!=='wall'){b.hidden=true;return}b.hidden=false;const hs=health(),hc=hs>=80?'#3ddc97':hs>=60?'#ffb020':'#ff4d6d',cause=CHG.filter(c=>c.on&&c.broke.length).sort((a,b)=>b.broke.length-a.broke.length).slice(0,3),bad=APPS.map(a=>({a,h:appHealth(a)})).filter(x=>x.h.st!=='Healthy').sort((x,y)=>y.h.b-x.h.b).slice(0,4);
 b.innerHTML=`<div class="wb1"><span style="color:${hc}">${hs}</span><small>network health</small></div><div class="wb2"><b>${new Date().toTimeString().slice(0,5)}</b> · ${esc(T.tenant)}</div><h5>Top causes</h5>${cause.map(c=>`<div>${pill(c.broke.length,'#ff4d6d')} ${esc(c.title)} <span class="mu">${ago(c.m)}</span></div>`).join('')||'<div class="mu">None</div>'}<h5>Applications not healthy</h5>${bad.map(x=>`<div>${pill(x.h.st,SC[x.h.st])} ${esc(x.a.name)} <span class="mu">${x.h.b?x.h.b+' blocked':x.h.w+' warnings'}</span></div>`).join('')||'<div class="mu">All healthy</div>'}`}
// --- saved views and view codes ---
const VKEY='nm_views_'+MODE;let VIEWS=[];try{VIEWS=JSON.parse(localStorage.getItem(VKEY))||[]}catch(e){}
const viewState=()=>({role:S.role,sub:S.sub,rg:S.rg,vnet:S.vnet,subnet:S.subnet,res:S.res,tab:S.tab,app:S.app,at:S.at,inc:S.incident,layers:{...S.layers}});
const viewCode=()=>btoa(unescape(encodeURIComponent(JSON.stringify(viewState())))).replace(/=+$/,'');
function applyView(v){if(!v)return;if(v.role)setRole(v.role,true);['sub','rg','vnet','subnet','res','tab','app'].forEach(k=>{if(v[k]!==undefined)S[k]=v[k]});if(v.layers)Object.assign(S.layers,v.layers);S.incident=!!v.inc;$('#incBtn').classList.toggle('on',S.incident);setAt(+v.at||0);tlbar();render()}
function decodeView(c){try{return JSON.parse(decodeURIComponent(escape(atob(c.trim()))))}catch(e){return null}}
function saveView(name){VIEWS=VIEWS.filter(x=>x.name!==name);VIEWS.unshift({name,v:viewState()});try{localStorage.setItem(VKEY,JSON.stringify(VIEWS.slice(0,30)))}catch(e){}PAL=null}
function syncHash(){try{history.replaceState(null,'','#v='+viewCode())}catch(e){}}
// ================= round 3: plain-language answers, exceptions, probes, cost =================
const OWN={waf:'the application team (WAF policy)',edge:'the edge / CDN team',nsg:'the application team that owns the subnet NSG',nic:'the VM owner (NIC-level NSG)',fw:PAN?'the network security team (Palo Alto policy)':'the network security team (firewall policy)',route:'the cloud network team (route tables)',link:'the on-premises network team and the connectivity provider',peer:'the cloud platform team (VNet peering)',avnm:'central network governance (Virtual Network Manager)',ingress:'the application team (publishing)',asym:'the cloud network team',dest:'the on-premises team'};
const FIXT={asym:'make request and reply take the same path: route the Application Gateway subnet to the firewall as well, or remove the backend UDR for the ingress range.',waf:'switch the WAF policy to Prevention mode.',nsg:'add an allow rule with a lower priority number than the rule that denies it, limited to this source and port.',nic:'allow the source in the NIC NSG of the VM.',fw:'if the flow is approved, add an allow rule for this source, destination and port in the right rule collection.',route:'correct the route table so this prefix goes to the firewall or the right next hop.',link:'restore the hybrid link; the link details hold the evidence to send.',peer:'turn on "Use remote gateways" on the spoke peering (and "Allow gateway transit" on the hub side).',avnm:'request an exception to the admin rule. An NSG cannot override it.',ingress:'publish the service through the firewall (DNAT) or Application Gateway.'};
function plain(t){const sd=`${t.src.name} → ${t.dst.name} on ${t.tp}${t.port?'/'+t.port:''}`;
 if(t.ok&&!t.warn)return {txt:`${sd} works. Nothing needs to change.`,own:''};
 if(t.ok){const w=t.H.find(h=>h.res==='warn');return {txt:`${sd} gets through, but with a risk: ${w.title}. ${w.detail}`,own:OWN[w.kind]||'the cloud network team'}}
 const b=t.H[t.block];return {txt:`${sd} does not work. It stops at step ${t.block+1}, ${b.title}: ${b.detail} To fix it, ${FIXT[b.kind]||'review this step.'}`,own:OWN[b.kind]||'the cloud network team'}}
function plainCard(t){const p=plain(t);return `<div class="card" style="border-color:#4cc9f0"><b>In plain words</b><br>${esc(p.txt)}${p.own?`<br><span class="mu">Who to involve: </span>${esc(p.own)}`:''}</div>`}
// standards exceptions (with expiry) and packs
const EKEY='nm_exc_'+MODE;let EXC=[];try{EXC=JSON.parse(localStorage.getItem(EKEY))||[]}catch(e){}
const saveExc=()=>{try{localStorage.setItem(EKEY,JSON.stringify(EXC))}catch(e){}};
const today=()=>new Date().toISOString().slice(0,10);
const excOf=v=>EXC.find(x=>x.pid===v.pid&&x.id===v.id);
const excLive=x=>x&&x.until>=today();
let EXCV=[];
const PACK=p=>p.pack||({'nsg-no-internet-ports':'CIS Azure network','subnet-requires-nsg':'CIS Azure network','no-public-ip':'CIS Azure network','spoke-udr-default-fw':'Azure landing zone','vnet-dns':'Azure landing zone','pe-dns-record':'Azure landing zone','naming':'Organisation','cidr-prefix':'Organisation'}[p.type]||'Organisation');
function excBlock(){let h=`<h4>Exceptions (${EXC.length})</h4>`;if(!EXC.length)return h+'<div class="card mu">None. Use "Add exception" on a violation to accept a risk until a date, with a reason. Expired exceptions turn back into violations.</div>';
 return h+EXC.map((x,i)=>`<div class="li"><b>${esc(x.title)}</b> ${excLive(x)?pill('until '+x.until,'#4cc9f0'):pill('expired '+x.until,'#ff4d6d')}<br><span class="mu">${esc(x.reason)} · ${esc(x.by)} · ${x.at}</span><br><button data-exdel="${i}">Remove</button></div>`).join('')}
function excForm(v){const k=v.pid+'|'+v.id;if(S.excFor!==k)return `<button data-exadd="${esc(k)}">Add exception</button>`;const d=new Date(Date.now()+30*864e5).toISOString().slice(0,10);
 return `<div class="card"><input id="exR" placeholder="Reason, e.g. vendor support access until migration" style="width:100%"><div class="row"><span class="mu">Until</span><input id="exU" type="date" value="${d}"><button id="exS" class="on">Save exception</button><button data-exadd="">Cancel</button></div></div>`}
function excHandlers(){document.querySelectorAll('[data-exadd]').forEach(b=>b.onclick=e=>{e.stopPropagation();S.excFor=b.dataset.exadd;panel()});
 document.querySelectorAll('[data-exdel]').forEach(b=>b.onclick=()=>{EXC.splice(+b.dataset.exdel,1);saveExc();render()});
 const s=$('#exS');if(s)s.onclick=()=>{const[pid,id]=S.excFor.split('|'),v=[...VIOL,...EXCV].find(x=>x.pid===pid&&x.id===id);EXC=EXC.filter(x=>!(x.pid===pid&&x.id===id));EXC.push({pid,id,title:v?v.title:id,reason:$('#exR').value||'No reason given',until:$('#exU').value||today(),by:SAVED.role,at:today()});saveExc();S.excFor='';render()};
 const ex=$('#pcExp');if(ex)ex.onclick=()=>{try{navigator.clipboard.writeText(JSON.stringify({standards:POL,exceptions:EXC},null,2)).catch(()=>{})}catch(e){}ex.textContent='Copied'};
 const im=$('#pcImp');if(im)im.onclick=()=>{try{const o=JSON.parse($('#pcTxt').value);if(Array.isArray(o.standards)){POL=o.standards;savePol()}if(Array.isArray(o.exceptions)){EXC=o.exceptions;saveExc()}render()}catch(e){im.textContent='Not valid JSON'}}}
// synthetic connection monitor tests
const rnd=(s=>()=>((s=Math.imul(s^s>>>15,2246822507)^Math.imul(s^s>>>13,3266489909),(s>>>0)%1000)/1000))(MODE.length*7919+17);
const PROBES=(()=>{const L=[];const mk=(name,s,d,port,tp,grp)=>{const tr=trace(s,d,port,tp),base=EP[d].kind==='onprem'?18+rnd()*14:2+rnd()*5;L.push({name,s,d,port,tp,grp,tr,base,ser:Array.from({length:24},()=>rnd())})};
 const hv=RS.find(r=>EP[r.id].vnet==='vnet-hub'&&!/Firewall/.test(r.type))||RS.find(r=>EP[r.id].kind==='azure');
 T.sites.forEach(si=>si.hosts.slice(0,1).forEach(h=>mk(`Hub to ${si.name}`,hv.id,h.id,h.ip==='10.20.0.4'?389:443,'TCP','Hybrid')));
 APPS.slice(0,LARGE?12:4).forEach(a=>{const f=ALLF.filter(x=>a.members.includes(x.s)&&a.members.includes(x.d))[0];if(f)mk(`${a.name}: ${EP[f.s].name} → ${EP[f.d].name}`,f.s,f.d,f.f.port,f.f.tp,'Application')});
 const ag=RS.find(r=>/Gateway/.test(r.type)&&r.type!=='VirtualNetworkGateway');if(ag)mk(`Internet to ${ag.name}`,'internet',ag.id,443,'TCP','Internet');return L})();
function probeStat(p){const t=p.tr,lk=t.H.find(h=>h.kind==='link'),deg=lk&&lk.res==='warn',fail=!t.ok?100:deg?(lk.detail.includes('IPsec')||/VPN/.test(lk.title)?18:4.2):0,rtt=!t.ok?null:Math.round((p.base*(deg?/SD-WAN/.test(lk.title)?4.8:2.2:1))*10)/10;
 return{fail,rtt,st:fail>=50?'Down':fail>0||rtt>100?'Degraded':'Healthy',ser:p.ser.map(v=>!t.ok?0:Math.max(1,rtt*(0.75+v*0.5)))}}
const spark2=(a,c)=>{const mx=Math.max(...a,1);return `<svg width="90" height="22" viewBox="0 0 90 22"><polyline fill="none" stroke="${c}" stroke-width="1.6" points="${a.map((v,i)=>`${i*90/(a.length-1)},${20-v/mx*18}`).join(' ')}"/></svg>`};
function probesTab(){const R=PROBES.map(p=>({p,s:probeStat(p)}));const bad=R.filter(x=>x.s.st!=='Healthy').length;
 let h=`<h4>Connection monitor (${PROBES.length} tests)</h4><div class="card">${bad?`<span class="bad">${bad} tests failing or degraded</span>`:'All tests healthy'}<br><span class="mu">Synthetic TCP checks every 60 seconds, as Network Watcher Connection Monitor runs them. Thresholds: any failed checks, or round trip over 100 ms. Click a test for its path.</span></div>`;
 ['Hybrid','Application','Internet'].forEach(gp=>{const l=R.filter(x=>x.p.grp===gp);if(!l.length)return;h+=`<h4>${gp}</h4>`+tbl(['Test','Failed','RTT','Last 24 min'],l.map(({p,s})=>`<tr data-go="trace:${p.s}|${p.d}|${p.port}|${p.tp}"><td>${esc(p.name)}<br><span class="mu">${p.tp}/${p.port}</span> ${pill(s.st,SC[s.st])}</td><td class="${s.fail?'bad':''}">${s.fail}%</td><td>${s.rtt==null?'–':s.rtt+' ms'}</td><td>${spark2(s.ser,SC[s.st])}</td></tr>`))});
 return h+`<h4>Query</h4><pre>NWConnectionMonitorTestResult\n| where TimeGenerated > ago(30m)\n| summarize failed = 100.0 * sum(ChecksFailed) / sum(ChecksTotal),\n            rtt = avg(AvgRoundTripTimeMs) by TestGroupName, SourceName, DestinationName\n| order by failed desc</pre>`}
// network cost (estimate from observed flows)
S.cost={fw:0.016,peer:0.01,inet:0.087,util:25};
function flowCost(x,R){const gb=(x.f.mbps||0)*324*R.util/100,e1=EP[x.s],e2=EP[x.d];let fw=0,pe=0,ie=0;
 if(x.tr.P.includes('fw'))fw=gb*R.fw;const az=e=>e&&e.kind==='azure',hops=(az(e1)&&e1.vnet!=='vnet-hub'?1:0)+(az(e2)&&e2.vnet!=='vnet-hub'?1:0);
 if(az(e1)&&az(e2)&&e1.vnet!==e2.vnet)pe=gb*2*R.peer*Math.max(1,hops);else if((az(e1)&&e1.vnet!=='vnet-hub')||(az(e2)&&e2.vnet!=='vnet-hub'))pe=gb*2*R.peer;
 if(e2&&e2.kind==='internet'&&x.tr.ok)ie=gb*R.inet;return{gb,fw,pe,ie,t:fw+pe+ie}}
const usd=v=>'$'+(v>=1000?Math.round(v).toLocaleString('en-US'):v.toFixed(0));
function costTab(){const R=S.cost,C=ALLF.map(x=>({x,c:flowCost(x,R)})),tot=k=>C.reduce((a,y)=>a+y.c[k],0),T0=tot('t');const bySub={};C.forEach(({x,c})=>{const e=EP[x.s].kind==='azure'?EP[x.s]:EP[x.d];if(e.kind!=='azure')return;const s=VN[e.vnet].sub;bySub[s]=(bySub[s]||0)+c.t});
 const hair=C.filter(({x})=>{const a=EP[x.s],b=EP[x.d];return a.kind==='azure'&&b.kind==='azure'&&a.vnet!==b.vnet&&VN[a.vnet].sub===VN[b.vnet].sub&&x.tr.P.includes('fw')&&x.tr.ok}).sort((a,b)=>b.c.t-a.c.t);
 const pe=C.filter(({x})=>{const a=EP[x.s],b=EP[x.d];return a.kind==='azure'&&b.kind==='azure'&&a.vnet!==b.vnet&&/private endpoint/i.test(b.type||'')}).sort((a,b)=>b.c.t-a.c.t);
 let h=`<h4>Network cost (monthly estimate)</h4><div class="card"><span style="font-size:26px;font-weight:700">${usd(T0)}</span> <span class="mu">per month for the monitored flows</span><br>Firewall data processing ${usd(tot('fw'))} · VNet peering ${usd(tot('pe'))} · Internet egress ${usd(tot('ie'))}<br><span class="mu">Worked out from observed Mbps, average utilisation and the rates below. These are example rates: set them to your agreement or the Azure pricing page. Fixed costs (firewall hours, gateways, ExpressRoute ports) are not included.</span></div>
 <div class="row"><label class="mu">Firewall $/GB<input data-cr="fw" value="${R.fw}" style="width:60px"></label><label class="mu">Peering $/GB each way<input data-cr="peer" value="${R.peer}" style="width:60px"></label></div><div class="row"><label class="mu">Internet egress $/GB<input data-cr="inet" value="${R.inet}" style="width:60px"></label><label class="mu">Avg utilisation %<input data-cr="util" value="${R.util}" style="width:50px"></label></div>`;
 h+=`<h4>By subscription</h4>`+tbl(['Subscription','Monthly'],Object.entries(bySub).sort((a,b)=>b[1]-a[1]).slice(0,15).map(([s,v])=>`<tr data-go="${LARGE?'sub:'+s:'tenant:'}"><td>${esc(subName(s))}</td><td>${usd(v)}</td></tr>`));
 h+=`<h4>Most expensive flows</h4>`+tbl(['From → To','GB/mo','Monthly'],C.slice().sort((a,b)=>b.c.t-a.c.t).slice(0,10).map(({x,c})=>`<tr data-go="trace:${x.s}|${x.d}|${x.f.port}|${x.f.tp}"><td>${esc(EP[x.s].name)}<br><span class="mu">→ ${esc(EP[x.d].name)} ${x.tr.P.includes('fw')?'· via firewall':''}</span></td><td>${Math.round(c.gb).toLocaleString('en-US')}</td><td>${usd(c.t)}</td></tr>`));
 h+=`<h4>Review candidates</h4><div class="card mu">Ideas to check with security before changing anything. Inspection may be required by policy.</div>`;
 if(hair.length)h+=`<div class="li"><b>${hair.length} flows between VNets of the same subscription go through the firewall</b> (${usd(hair.reduce((a,y)=>a+y.c.t,0))}/month). If policy allows, a direct peering or Virtual Network Manager connectivity group with NSGs would avoid firewall processing and the second peering hop.</div>`;
 if(pe.length)h+=`<div class="li"><b>${pe.length} flows reach private endpoints in another VNet</b> (${usd(pe.reduce((a,y)=>a+y.c.t,0))}/month). A private endpoint in the consumer's VNet removes the peering charge.</div>`;
 return h}
function ingViol(){const p=POL.find(x=>x.type==='ingress-waf'&&x.on);if(!p||!ING)return[];const V=[];
 [ING.a1,ING.a2].forEach(a=>{if(a.waf!=='Prevention')V.push({pid:p.id,pn:p.name,sev:p.sev,scope:'res',id:a.id,node:'ing',subs:[],title:`${a.name}: WAF in ${a.waf} mode`,detail:`Attacks against ${a.host} are logged but not blocked.`,fix:p.fix});
  const b=RS.find(r=>r.id===a.backend),tr=ALLF.find(x=>x.s==='internet'&&x.d===b.id);if(tr&&tr.tr.H.some(h=>h.kind==='asym'))V.push({pid:p.id,pn:p.name,sev:p.sev,scope:'res',id:b.id,node:'ing',subs:[],title:`${a.host}: asymmetric return path`,detail:tr.tr.H.find(h=>h.kind==='asym').detail,fix:p.fix})});return V}
// ingress node details
const ingInfo={tm:()=>`<h4>Traffic Manager tm-contoso</h4><div class="card">DNS-based routing (priority). It answers name queries for www.contoso.com and api.contoso.com with the Front Door endpoint. It never carries traffic, so it is shown as a DNS step, not a hop.</div><p><button data-go="back:">Back</button></p>`,
 afd:()=>`<h4>Front Door Premium afd-contoso</h4><div class="card">Global edge with a WAF policy in Prevention mode. Origin groups:<br>• www.contoso.com → ${ING.a1.name} (public listener)<br>• api.contoso.com → ${ING.a2.name} (public listener)<br><span class="mu">With Premium, origins can also be reached over Private Link; discovery reads this from the origin configuration.</span></div><p><button data-go="back:">Back</button></p>`,
 ing:()=>{const row=(a,b)=>{const tr=trace('internet',b.id,443,'TCP'),c=tr.ok?(tr.warn?'#ffb020':'#3ddc97'):'#ff4d6d',fw=tr.P.includes('fw');return `<div class="card" style="border-color:${c}"><b>${a.name}</b> · ${a.host} · WAF ${a.waf==='Prevention'?pill('Prevention','#3ddc97'):pill('Detection','#ffb020')}<br>Backend ${esc(b.name)} (${b.ip}) in ${esc(VN[SN[b.subnet].vnet].name)}<br>Design: <b>${fw?'Application Gateway in front of the firewall':'Application Gateway in parallel with the firewall'}</b><br>Result: <b style="color:${c}">${tr.verdict}</b>${tr.ok?'':` at ${esc(tr.H[tr.block].title)}`}<br><button data-go="trace:internet|${b.id}|443|TCP">Open in path analyzer</button></div>`};
  return `<h4>vnet-ingress-eus2 (Connectivity subscription)</h4><div class="card">10.9.0.0/24 · subnet snet-agw-ingress 10.9.0.0/26 · route table rt-agw-ingress<br>Peered to the hub and directly to ${esc(VN[SN[ING.b2.subnet].vnet].name)}.<br><span class="mu">Whether ingress traffic crosses the firewall is decided by the effective routes on the Application Gateway subnet and, for the reply, on the backend subnet. Both directions must match.</span></div>`+row(ING.a1,ING.b1)+row(ING.a2,ING.b2)+`<p><button data-go="back:">Back</button></p>`}};
// resource group flow view
const rgRes=()=>RS.filter(r=>SN[r.subnet]&&VN[SN[r.subnet].vnet].rg===S.rg);
function rgFlows(){if(!S.rg)return[];const ids=new Set(rgRes().map(r=>r.id));return ALLF.filter(({s,d})=>ids.has(s)||ids.has(d)).map(x=>({...x,dir:ids.has(x.s)&&ids.has(x.d)?'Internal':ids.has(x.s)?'Outbound':'Inbound'}))}
function rgTab(){if(!S.rg)return '<div class="card mu">Pick a resource group in the filter bar.</div>';
 const rs=rgRes(),fl=rgFlows(),bl=fl.filter(x=>!x.tr.ok).length,mb=fl.reduce((a,x)=>a+(x.f.mbps||0),0),vns=[...new Set(rs.map(r=>SN[r.subnet].vnet))];
 let h=`<h4>Resource group ${esc(S.rg)}</h4><div class="card">${rs.length} resources in ${vns.length} VNet${vns.length>1?'s':''} (${esc(vns.map(v=>VN[v].name).join(', '))})<br>${fl.length} flows · ${fl.filter(x=>x.dir==='Inbound').length} inbound · ${fl.filter(x=>x.dir==='Outbound').length} outbound · ${fl.filter(x=>x.dir==='Internal').length} internal · ${bl?`<span class="bad">${bl} blocked</span>`:'none blocked'} · ${Math.round(mb)} Mbps total<br><span class="mu">The canvas shows only these flows. Click a row to open the path analyzer for it.</span></div>`;
 ['Inbound','Outbound','Internal'].forEach(dr=>{const l=fl.filter(x=>x.dir===dr).sort((a,b)=>(a.tr.ok-b.tr.ok)||((b.f.mbps||0)-(a.f.mbps||0)));if(!l.length)return;
  h+=`<h4>${dr} (${l.length})</h4>`+tbl(['From → To','Protocol','Mbps','Result'],l.slice(0,40).map(x=>`<tr data-go="trace:${x.s}|${x.d}|${x.f.port}|${x.f.tp}"><td>${esc(EP[x.s].name)}<br><span class="mu">→ ${esc(EP[x.d].name)}</span></td><td>${x.f.k||''}<br><span class="mu">${x.f.tp}/${x.f.port}</span></td><td>${x.f.mbps||''}</td><td>${x.tr.ok?pill(x.tr.warn?'allowed (warn)':'allowed',x.tr.warn?'#ffb020':'#3ddc97'):pill('blocked','#ff4d6d')+`<br><span class="mu">${esc(x.tr.H[x.tr.block].title)}</span>`}</td></tr>`))+(l.length>40?`<div class="mu">+${l.length-40} more not listed</div>`:'')});
 const cnt={};fl.forEach(x=>{[x.s,x.d].forEach(i=>{cnt[i]=(cnt[i]||0)+1})});
 h+=`<h4>Resources and their flow counts</h4>`+tbl(['Resource','Subnet','Flows'],rs.slice().sort((a,b)=>(cnt[b.id]||0)-(cnt[a.id]||0)).slice(0,40).map(r=>`<tr data-go="res:${r.id}"><td>${esc(r.name)}</td><td class="mu">${esc(r.subnet)}</td><td>${cnt[r.id]||0}</td></tr>`))+(rs.length>40?`<div class="mu">+${rs.length-40} more resources</div>`:'');
 return h}
function bypassCard(){const by=T.subnets.filter(s=>(RT.tables[s.rt]||[]).some(r=>r.nh==='Internet'&&r.prefix==='0.0.0.0/0'));if(!by.length)return '';
 return `<h4>Internet traffic that skips the ${FWT}</h4><div class="card" style="border-color:#ff4d6d"><b class="bad">${by.length} subnets send 0.0.0.0/0 straight to the Internet</b><br><span class="mu">Their route table has a UDR 0.0.0.0/0 → Internet. It replaces the default route to the firewall, so every Internet-bound flow from them (any port, any protocol) is not inspected or logged by the firewall. This breaks the standard "spoke default route to firewall". Traffic to other VNets and on-premises still follows its own routes.</span><br>${by.slice(0,12).map(s=>`<div class="li" data-go="subnet:${s.name}|routes">${esc(s.name)} <span class="mu">${esc(s.rt)} · ${esc(VN[s.vnet].name)}</span></div>`).join('')}${by.length>12?`<div class="mu">+${by.length-12} more</div>`:''}
 <span class="mu"><br>What may legitimately go direct: Azure platform traffic (168.63.129.16 for DNS and health probes, 169.254.169.254 metadata) is never routed by UDRs, and some PaaS management planes (SQL MI, API Management, AKS) need narrow service-tag routes to the Internet. Those are specific prefixes, not 0.0.0.0/0.</span></div>`}
function pkHTML(w){const q=S.pk[w];return `<div class="pk" data-w="${w}"><div class="row"><select data-f="sub"></select><select data-f="rg"></select></div><div class="row"><select data-f="vnet"></select><select data-f="subnet"></select></div><div class="row"><input data-f="q" placeholder="Search name or IP" value="${esc(q.q)}" style="flex:1"></div><select id="${w==='src'?'tSrc':'tDst'}" size="5" style="width:100%;max-width:none"></select><div class="mu" data-f="cnt"></div></div>`}
function pkInit(w,sel){const el=document.querySelector(`.pk[data-w="${w}"]`),q=S.pk[w],f=n=>el.querySelector(`[data-f=${n}]`),sl=el.querySelector('select[size]');
 const az=Object.values(EP).filter(e=>e.kind==='azure'),opt=(l,all)=>`<option value="">${all}</option>`+l.map(x=>`<option value="${esc(x[0])}">${esc(x[1])}</option>`).join('');
 const fill=()=>{const subs=T.subs.filter(s=>T.vnets.some(v=>v.sub===s.id)),vn1=T.vnets.filter(v=>!q.sub||v.sub===q.sub),rgs=[...new Set(vn1.map(v=>v.rg))],vn2=vn1.filter(v=>!q.rg||v.rg===q.rg),sn=T.subnets.filter(s=>(!q.vnet?vn2.some(v=>v.id===s.vnet):s.vnet===q.vnet));
  f('sub').innerHTML=opt(subs.map(s=>[s.id,s.name]),'All subscriptions');f('rg').innerHTML=opt(rgs.map(r=>[r,r]),'All resource groups');f('vnet').innerHTML=opt(vn2.map(v=>[v.id,v.name]),'All VNets');f('subnet').innerHTML=opt(sn.slice(0,200).map(s=>[s.name,s.name]),'All subnets');
  f('sub').value=q.sub;f('rg').value=q.rg;f('vnet').value=q.vnet;f('subnet').value=q.subnet};
 const list=fresh=>{const t=q.q.toLowerCase(),hit=e=>!t||e.name.toLowerCase().includes(t)||(e.ip||'').includes(t);let m=az.filter(e=>(!q.sub||VN[e.vnet].sub===q.sub)&&(!q.rg||VN[e.vnet].rg===q.rg)&&(!q.vnet||e.vnet===q.vnet)&&(!q.subnet||e.subnet===q.subnet)&&hit(e));
  const off=!q.sub&&!q.rg&&!q.vnet&&!q.subnet?Object.values(EP).filter(e=>e.kind!=='azure'&&hit(e)):[];
  const cur=fresh?null:EP[q.sel||sel],tot=m.length+off.length;m=m.slice(0,150);const o=e=>`<option value="${e.id}">${esc(e.name)} (${e.ip})</option>`;
  let ht=(m.length?`<optgroup label="Azure resources">${m.map(o).join('')}</optgroup>`:'')+(off.length?`<optgroup label="On-premises">${off.map(o).join('')}</optgroup>`:'');
  if(cur&&!m.includes(cur)&&!off.includes(cur))ht=`<optgroup label="Selected (outside the current filter)">${o(cur)}</optgroup>`+ht;sl.innerHTML=ht;
  const want=fresh?'':(q.sel||sel);sl.value=sl.querySelector(`[value="${want}"]`)?want:(sl.options[0]||{}).value;q.sel=sl.value;
  f('cnt').textContent=`${Math.min(tot,150)} of ${tot} shown${tot>150?'. Narrow the filters or search to see the rest.':''}`};
 fill();list();
 ['sub','rg','vnet','subnet'].forEach(n=>f(n).onchange=e=>{q[n]=e.target.value;if(n==='sub'){q.rg=q.vnet=q.subnet=''}if(n==='rg'){q.vnet=q.subnet=''}if(n==='vnet'){q.subnet=''}fill();list(1)});
 f('q').oninput=e=>{q.q=e.target.value;list(1)};sl.onchange=()=>{q.sel=sl.value}}
// detailed hop-by-hop flow for a trace
const KL={dns:'DNS',edge:'AFD',waf:'WAF',avnm:'AVNM',nic:'NIC',nat:'NAT',peer:'PEER',ret:'RET',nsg:'NSG',route:'UDR',fw:'FW',link:'LINK',subnet:'SNET',vnet:'VNET',egress:'OUT',ingress:'IN',dest:'DST',pe:'PE',res:'RES',asym:'ASYM',hide:'...'};
function epInfo(e){if(e.kind==='azure'){const v=VN[e.vnet],sb=T.subs.find(s=>s.id===v.sub);return `${e.ip} · ${esc(e.type||'')}<br><span class="mu">${esc(e.subnet)} · ${esc(v.name)} · ${esc(sb?sb.name:'')}</span>`}
 if(e.kind==='onprem')return `${e.ip}<br><span class="mu">${esc((SITE[e.site]||{}).name||'On-premises')}</span>`;return `${esc(e.ip||'')}`}
function traceFlow(t){const k=S.traceIn&&S.traceIn.k,pk={SSH:'ADMIN',RDP:'ADMIN'}[k]||(PR[k]?k:'HTTPS'),gl=glyph(pk),col=x=>RC[x.res]||'#8e9bb8';
 let h=`<h4>Traffic flow, hop by hop</h4><div class="tchips"><span style="--c:#4cc9f0">${esc(t.src.name)}</span>`+t.H.map((x,j)=>`<b>→</b><span style="--c:${j>t.block&&t.block>=0?'#33405f':col(x)}">${j===t.block?'✕ ':''}${esc(KL[x.kind]||x.kind)}</span>`).join('')+`<b>→</b><span style="--c:${t.ok?'#3ddc97':'#33405f'}">${esc(t.dst.name)}</span></div><div class="tf">`;
 const seg=(on,c)=>`<div class="tseg${on?'':' off'}" style="--c:${on?c:'#33405f'}">${on?[0,1].map(d=>`<i style="animation-delay:${d*.65}s">${gl}</i>`).join(''):''}</div>`;
 h+=`<div class="tn ep"><div class="ic" style="--c:#4cc9f0">SRC</div><div><b>${esc(t.src.name)}</b> <span class="mu">source</span><br>${epInfo(t.src)}</div></div>`;
 t.H.forEach((x,j)=>{const after=t.block>=0&&j>t.block,c=col(x);h+=seg(!after,j===0?'#4cc9f0':col(t.H[j-1]));
  h+=`<div class="tn${j===t.block?' blk':''}${after?' dim':''}"><div class="ic" style="--c:${j===t.block?'#ff4d6d':c}">${j===t.block?'✕':esc(KL[x.kind]||x.kind)}</div><div><span class="mu">Step ${j+1}</span> <b>${esc(x.title)}</b>${j===t.block?` ${pill('BLOCKED HERE','#ff4d6d')}`:x.res==='warn'?` ${pill('warning','#ffb020')}`:''}<br><span class="mu">${esc(x.detail)}</span></div></div>`});
 h+=seg(t.ok,t.H.length?col(t.H[t.H.length-1]):'#3ddc97');
 h+=`<div class="tn ep${t.ok?'':' dim'}"><div class="ic" style="--c:${t.ok?'#3ddc97':'#5d6b8c'}">DST</div><div><b>${esc(t.dst.name)}</b> <span class="mu">destination · ${t.tp}${t.port?'/'+t.port:''}</span><br>${epInfo(t.dst)}${t.ok?'':'<br><span class="bad">Traffic never arrives here.</span>'}</div></div></div>`;
 return h}
// trace tab
const PP=[['HTTPS',443,'TCP'],['HTTP',80,'TCP'],['SSH',22,'TCP'],['RDP',3389,'TCP'],['SQL',1433,'TCP'],['LDAP',389,'TCP'],['DNS',53,'UDP'],['SMB',445,'TCP'],['ICMP',0,'ICMP']];
function epOpts(sel){const g=(l,f)=>`<optgroup label="${l}">${Object.values(EP).filter(f).map(e=>`<option value="${e.id}" ${e.id===sel?'selected':''}>${esc(e.name)} (${e.ip})</option>`).join('')}</optgroup>`;return g('Azure resources',e=>e.kind==='azure')+g('On-premises',e=>e.kind==='onprem')+g('Internet',e=>e.kind==='internet')}
function traceTab(){const it0=ISS.find(x=>x.act&&x.act.trace),i=S.traceIn||(it0?{src:it0.act.trace[0],dst:it0.act.trace[1],k:'SQL',port:it0.act.trace[2],tp:it0.act.trace[3]}:{src:RS[0].id,dst:RS[1].id,k:'HTTPS',port:443,tp:'TCP'});
 S.pkSel={src:i.src,dst:i.dst};S.pk.src.sel=i.src;S.pk.dst.sel=i.dst;let h=`<h4>Path analyzer</h4><div class="row"><span class="mu" style="width:50px">From</span></div>${pkHTML('src')}<div class="row"><span class="mu" style="width:50px">To</span></div>${pkHTML('dst')}
 <div class="row"><span class="mu" style="width:50px">Protocol</span><select id="tPr">${PP.map(p=>`<option value="${p[0]}" ${p[0]===i.k?'selected':''}>${p[0]} ${p[1]?p[2]+'/'+p[1]:'ICMP'}</option>`).join('')}</select><button id="tGo" class="on">Trace</button></div>`;
 if(S.trace){const t=S.trace,c=t.verdict==='Blocked'?'#ff4d6d':t.warn?'#ffb020':'#3ddc97';
  h+=`<div class="card" style="border-color:${c}"><b style="color:${c}">${t.verdict}</b> · ${esc(t.src.name)} → ${esc(t.dst.name)} · ${t.tp}${t.port?'/'+t.port:''}${t.ok?'':`<br><span class="bad">Blocked at: ${esc(t.H[t.block].title)}</span><br><span class="mu">${esc(t.H[t.block].detail)}</span>`}</div>`;
  h+=plainCard(t)+traceFlow(t);
  h+=`<h4>All common protocols between these two</h4>`+tbl(['Protocol','Result','Blocked at'],PP.map(p=>{const r=trace(t.src.id,t.dst.id,p[1],p[2]);return `<tr data-go="trace:${t.src.id}|${t.dst.id}|${p[1]}|${p[2]}"><td>${p[0]}</td><td>${r.ok?pill(r.warn?'allowed (warn)':'allowed',r.warn?'#ffb020':'#3ddc97'):pill('blocked','#ff4d6d')}</td><td class="mu">${r.ok?'':esc(r.H[r.block].title)}</td></tr>`}))+`<p><button id="tCopy">Copy ticket summary</button></p>`}
 else h+='<div class="card mu">Choose a source, destination and protocol, then Trace. The analyzer checks the source NSG, route table, firewall (Azure Firewall or Palo Alto), hybrid link and the destination NSG, and shows where the flow stops.</div>';
 return h}
// routes tab
function routesTab(){const sn=S.subnet?[S.subnet]:S.vnet?T.subnets.filter(s=>s.vnet===S.vnet).map(s=>s.name):[];
 let h=`<h4>Show route types</h4><div class="row">${['UDR','Static','BGP','System'].map(t=>`<label><input type="checkbox" data-rt="${t}" ${S.rtype[t]?'checked':''}> ${t}</label>`).join('')}</div>`;
 h+=`<div class="row"><input id="rIp" placeholder="Test destination IP, e.g. 10.20.0.4" style="flex:1"><button id="rGo">Lookup</button></div><div id="rRes"></div>`;
 if(!sn.length){h+='<h4>All subnets</h4>'+tbl(['Subnet','Route table','UDR','Flags'],T.subnets.map(s=>{const u=RT.tables[s.rt]||[],bad=u.some(r=>r.nh==='None'),by=u.some(r=>r.nh==='Internet');return `<tr data-go="subnet:${s.name}|routes"><td>${s.name}</td><td>${s.rt||'-'}</td><td>${u.length}</td><td>${bad?pill('blackhole','#ff4d6d'):''}${by?pill('bypass','#ffb020'):''}</td></tr>`}));h+='<h4>Learned from on-premises</h4>'+tbl(['Prefix','Type','Via'],RT.hybridAdv.map(a=>`<tr><td>${a.prefix}</td><td>${pill(a.type,a.type==='BGP'?'#2dd4bf':'#f0abfc')}</td><td class="mu">${esc(a.nhName)}</td></tr>`));return h}
 sn.forEach(n=>{const rs=effRoutes(n).filter(r=>S.rtype[r.src]);h+=`<h4>Effective routes: ${n}</h4>`+tbl(['Source','Prefix','Next hop','State'],rs.map(r=>{const bad=r.nh==='None',by=r.nh==='Internet'&&r.src==='UDR';return `<tr style="${r.active?'':'opacity:.45'}"><td>${pill(r.src,{UDR:'#b388ff',Static:'#f0abfc',BGP:'#2dd4bf',System:'#8e9bb8'}[r.src])}</td><td>${r.prefix}</td><td class="${bad?'bad':by?'warn':''}">${r.nh}<br><span class="mu">${esc(r.nhName||'')}</span></td><td>${r.active?'Active':'Overridden'}</td></tr>`}))});return h}
// dns tab
function dnsTab(){
 let h=`<h4>DNS by VNet</h4>`+tbl(['VNet','Resolves with'],T.vnets.map(v=>`<tr><td>${v.name}</td><td class="mu">${esc(v.dns)}</td></tr>`));
 h+=`<h4>Private Resolver forwarding rules</h4>`+tbl(['Domain','Forwards to'],DNS.rules.map(r=>`<tr><td>${esc(r.domain)}</td><td>${esc(r.target)}<br><span class="mu">${esc(r.via)}</span></td></tr>`));
 h+=`<h4>Private DNS zones</h4>`+tbl(['Zone','Linked to'],DNS.zones.map(z=>`<tr><td>${esc(z.name)}<br><span class="mu">${esc(z.records)}</span></td><td class="mu">${z.links.join(', ')}</td></tr>`));
 h+=`<h4>Sample queries (click to animate)</h4>`+DNS.queries.map(q=>`<div class="li" data-go="dnsq:${q.id}" ${S.dnsq===q.id?'style="border-color:#ffb020"':''}>${pill(q.result.split(' ')[0],q.fail!=null?'#ff4d6d':'#3ddc97')} <b>${esc(q.name)}</b><br><span class="mu">${q.client} · ${q.qt} · ${q.ms} ms</span></div>`).join('');
 const q=getQ(S.dnsq);
 if(q){h+=`<h4>Resolution path</h4>`+q.steps.map((s,i)=>`<div class="hop"><i style="background:${q.fail===i?'#ff4d6d':'#ffb020'}"></i><div><b>${i+1}.</b> ${esc(s.t)}${q.fail===i?` ${pill('FAILS HERE','#ff4d6d')}`:''}</div></div>`).join('');
  if(q.cause)h+=`<div class="card"><b>Cause</b><br>${esc(q.cause)}<br><br><b>Fix</b><br>${esc(q.fix)}</div>`}
 return h}
function issuesTab(){return `<h4>${ISS.length} open issues</h4>`+ISS.map(i=>`<div class="li" data-go="issue:${i.id}">${pill(i.type,TYC[i.type])} ${pill(i.sev,i.sev==='High'?'#ff4d6d':'#ffb020')}<br>${esc(i.title)}</div>`).join('')}
// ---------- standards, SIEM, KPI ----------
const EVS=()=>SI.events.filter(e=>S.siemSrc==='all'||e.src===S.siemSrc);
const ago=m=>m<60?m+' min ago':Math.floor(m/60)+' h '+(m%60)+' min ago';
function polTab(){const cp=POL.filter(p=>p.on),cs=cp.length?Math.round(100*cp.filter(p=>!VIOL.some(v=>v.pid===p.id)).length/cp.length):100;let h=`<h4>Network standards</h4><div class="card"><b style="font-size:20px;color:${cs>=80?'#3ddc97':cs>=50?'#ffb020':'#ff4d6d'}">${cs}%</b> <span class="mu">of enforced standards fully compliant</span><br>${POL.filter(p=>p.on).length} of ${POL.length} standards enforced · <b class="${VIOL.length?'bad':'okc'}">${VIOL.length} violation${VIOL.length===1?'':'s'}</b><br><span class="mu">Edit, disable or add standards. Changes are saved in this browser and re-checked at once.</span></div>`;
 POL.forEach((p,i)=>{const vs=VIOL.filter(v=>v.pid===p.id),pt=PTYPES[p.type];
  h+=`<div class="pol ${p.on?(vs.length?'v':'g'):''}"><div class="row" style="margin:0"><label class="sw"><input type="checkbox" data-pon="${i}" ${p.on?'checked':''}><i></i></label><b style="flex:1">${esc(p.name)}</b>${pill(p.sev,SEVC[p.sev])}</div><div class="mu">${pt?pt.n:p.type}${p.custom?' · custom':''} · ${pill(PACK(p),'#2f4b8f')}${EXCV.filter(v=>v.pid===p.id).length?' · '+EXCV.filter(v=>v.pid===p.id).length+' excepted':''}</div>`;
  (pt?pt.p:[]).forEach(([k,l])=>{h+=`<label class="mu" style="font-size:11px">${l}<input type="text" data-pp="${i}|${k}" value="${esc((p.params||{})[k]||'')}"></label>`});
  h+=`<div class="row"><select data-ps="${i}">${['High','Medium','Low'].map(s=>`<option ${s===p.sev?'selected':''}>${s}</option>`).join('')}</select><button data-pdel="${i}">Delete</button></div>`;
  if(p.on)h+=vs.length?vs.map(v=>`<div class="li" data-go="${v.scope==='subnet'?'subnet:'+v.id:v.scope==='vnet'?'vnet:'+v.id:v.scope==='res'?'res:'+v.id:v.subs[0]?'subnet:'+v.subs[0]:'tenant:'}"><span class="bad">${esc(v.title)}</span><br><span class="mu">${esc(v.detail)}</span><br><span class="mu">Fix: ${esc(v.fix||'')}</span><br>${excForm(v)}</div>`).join(''):'<div class="okc">Compliant</div>';
  h+='</div>'});
 h+=`<h4>Add a standard</h4><div class="card"><input id="npN" type="text" placeholder="Name, e.g. No SSH from the Internet" style="width:100%"><div class="row"><select id="npT">${Object.entries(PTYPES).map(([k,v])=>`<option value="${k}">${v.n}</option>`).join('')}</select></div><div id="npP"></div><div class="row"><select id="npS"><option>High</option><option selected>Medium</option><option>Low</option></select><button id="npA" class="on">Add</button></div></div><p><button id="npR">Reset to defaults</button></p>`+excBlock()+`<h4>Policy as code</h4><div class="card mu">Export standards and exceptions as JSON to keep in Git and review in pull requests, or paste a pack to import it.</div><p><button id="pcExp">Copy as JSON</button></p><textarea id="pcTxt" rows="3" style="width:100%;box-sizing:border-box" placeholder="Paste exported JSON here"></textarea><p><button id="pcImp">Import</button></p>`;
 return h}
function polHandlers(){document.querySelectorAll('[data-pon]').forEach(c=>c.onchange=()=>{POL[+c.dataset.pon].on=c.checked;savePol();render()});
 document.querySelectorAll('[data-pp]').forEach(c=>c.onchange=()=>{const[i,k]=c.dataset.pp.split('|');POL[+i].params=POL[+i].params||{};POL[+i].params[k]=c.value;savePol();render()});
 document.querySelectorAll('[data-ps]').forEach(c=>c.onchange=()=>{POL[+c.dataset.ps].sev=c.value;savePol();render()});
 document.querySelectorAll('[data-pdel]').forEach(c=>c.onclick=()=>{POL.splice(+c.dataset.pdel,1);savePol();render()});
 const sel=$('#npT'),paint=()=>{$('#npP').innerHTML=PTYPES[sel.value].p.map(([k,l])=>`<label class="mu" style="font-size:11px">${l}<input type="text" data-np="${k}" style="width:100%"></label>`).join('')};sel.onchange=paint;paint();
 $('#npA').onclick=()=>{const params={};document.querySelectorAll('[data-np]').forEach(i=>params[i.dataset.np]=i.value);POL.push({id:'c-'+Date.now(),name:$('#npN').value||PTYPES[sel.value].n,type:sel.value,params,sev:$('#npS').value,on:true,custom:true,fix:'Change the configuration to meet the standard.'});savePol();render()};
 $('#npR').onclick=()=>{POL=JSON.parse(JSON.stringify(ST.policies));savePol();render()}}
function siemTab(){const ev=EVS().slice().sort((a,b)=>a.m-b.m);
 let h=`<h4>SIEM integrations</h4>`+SI.sources.map(s=>`<div class="card"><span style="color:#3ddc97">●</span> <b>${esc(s.name)}</b> ${pill(s.lang,'#b388ff')}<br><span class="mu">${esc(s.detail)}</span><br><span class="mu">${s.status} · ingestion delay ${s.latency} · ${SI.events.filter(e=>e.src===s.id).length} network events in the last 2.5 hours</span></div>`).join('');
 h+=`<div class="tg">${[['all','All'],['sentinel','Sentinel'],['splunk','Splunk']].map(([k,l])=>`<button data-go="siem:${k}" class="${S.siemSrc===k?'on':''}">${l}</button>`).join('')}</div>`;
 const NB=8,BW=20,bk=Array.from({length:NB},()=>({}));ev.forEach(e=>{const b=Math.min(NB-1,Math.floor(e.m/BW));bk[b][e.sev]=(bk[b][e.sev]||0)+1});
 const mx=Math.max(1,...bk.map(b=>Object.values(b).reduce((a,c)=>a+c,0)));
 let sg=`<svg viewBox="0 0 380 112" style="width:100%">`;
 bk.slice().reverse().forEach((b,i)=>{let y=90;Object.keys(SEVC).forEach(k=>{const c=b[k]||0;if(!c)return;const hh=c/mx*70;y-=hh;sg+=`<rect x="${10+i*46}" y="${y}" width="36" height="${hh}" rx="3" fill="${SEVC[k]}"/>`});sg+=T_(28+i*46,105,((NB-1-i)*BW)+'-'+((NB-i)*BW),{z:9,c:'#8e9bb8'})});
 sg+='</svg>';
 h+=`<h4>Events over time (minutes ago)</h4>${sg}<div class="mu" style="font-size:11px">${Object.entries(SEVC).map(([k,c])=>`<span style="color:${c}">■</span> ${k}`).join('  ')}</div>`;
 const kinds={};ev.forEach(e=>kinds[e.kind]=(kinds[e.kind]||0)+1);const km=Math.max(1,...Object.values(kinds));
 h+=`<h4>By type</h4>`+Object.entries(kinds).map(([k,c])=>`<div class="row" style="margin:3px 0"><span style="width:96px" class="mu">${esc(k)}</span><div style="height:10px;border-radius:5px;background:linear-gradient(90deg,#7c6bd6,#b388ff);width:${c/km*200}px"></div><b>${c}</b></div>`).join('');
 h+=`<h4>Events (click one for the raw log)</h4>`+ev.map(e=>{const open=S.evOpen===e.id;return `<div class="ev" style="--sc:${SEVC[e.sev]}" data-go="evopen:${e.id}">${pill(e.sev,SEVC[e.sev])} ${pill(e.src==='sentinel'?'Sentinel':'Splunk',e.src==='sentinel'?'#4cc9f0':'#8bd17c')} <b>${esc(e.title)}</b><br><span class="mu">${ago(e.m)} · ${esc(e.kind)}</span>${open?`<div style="margin-top:6px">${esc(e.summary)}</div><pre>${esc(e.raw)}</pre><div class="mu">${e.src==='sentinel'?'KQL':'SPL'} query</div><pre>${esc(e.query)}</pre><button data-go="siem:node:${e.node}">Show on topology</button> ${e.ent?`<button data-go="trace:${e.ent[0]}|${e.ent[1]}|${e.ent[2]}|${e.ent[3]}">Trace this flow</button>`:''}`:''}</div>`}).join('');
 return h}
function recScope(r){const e=EP[r.res];if(S.res)return r.res===S.res;if(S.subnet)return e.subnet===S.subnet;if(S.vnet)return e.vnet===S.vnet;if(LARGE&&S.sub)return e.vnet&&VN[e.vnet].sub===S.sub;return true}
function recList(){let list=REC.filter(recScope);if(S.recF!=='all')list=list.filter(r=>r.state===S.recF);const q=(S.recQ||'').toLowerCase();if(q)list=list.filter(r=>(r.fqdn+' '+r.res+' '+r.zone).toLowerCase().includes(q));
 const total=list.length;list=list.slice(0,S.recN);let h='';
 const by={};list.forEach(r=>{const sn=EP[r.res].subnet;(by[sn]=by[sn]||[]).push(r)});
 T.subnets.filter(x=>by[x.name]).forEach(x=>{h+=`<h4>${x.name} <span class="mu" style="text-transform:none">${VN[x.vnet].name}</span></h4>`+by[x.name].map(r=>{const c=RSC[r.state],lab={up:'Up',warn:'Warning',down:'Down'}[r.state],ic={up:'✔',warn:'!',down:'✖'}[r.state];
  return `<div class="li" style="border-left:3px solid ${c}" data-go="dnsq:rec:${r.res}"><div class="row" style="margin:0"><span style="display:inline-flex;width:20px;height:20px;border-radius:50%;background:${c};color:#04101a;font-weight:800;align-items:center;justify-content:center;flex:none">${ic}</span><b style="flex:1">${esc(EP[r.res].name.split(' (')[0])}</b>${pill(lab,c)}</div><div style="margin-top:3px;word-break:break-all">${esc(r.fqdn)}</div><div class="mu">Zone ${esc(r.zone)} · ${r.type} ${esc(r.value)} · ${esc(r.source)}</div><div class="mu">Lookup returns <b style="color:${c}">${esc(r.got)}</b> in ${r.ms} ms via ${esc(r.via)}</div>${r.cause?`<div class="${r.state==='down'?'bad':'warn'}" style="margin-top:3px">${esc(r.cause)}</div>`:''}</div>`}).join('')});
 if(!total)h+='<div class="mu">No records match.</div>';
 if(total>list.length)h+=`<p><button data-go="recmore:1">Show ${Math.min(60,total-list.length)} more (${total-list.length} left)</button></p>`;
 return `<div class="mu" style="margin-top:6px">Showing ${list.length} of ${total} records</div>`+h}
function recTab(){const n={up:0,warn:0,down:0};REC.forEach(r=>n[r.state]++);
 let h=`<h4>Private DNS records and resolution</h4><div class="card"><span class="okc">✔ ${n.up} up</span> · <span class="warn">! ${n.warn} warning</span> · <span class="bad">✖ ${n.down} down</span> of ${REC.length} resources<br><span class="mu">Each row shows the record in the private DNS zone, what a lookup returns, and which resolver answered. The list follows the subscription, VNet or subnet you selected.</span></div>`;
 h+=`<div class="row"><input id="recQ" type="text" placeholder="Search name, FQDN or zone" value="${esc(S.recQ||'')}" style="flex:1"></div><div class="tg">${[['all','All'],['down','Down'],['warn','Warning'],['up','Up']].map(([k,l])=>`<button data-go="recf:${k}" class="${S.recF===k?'on':''}">${l}</button>`).join('')}</div>`;
 if(S.vnet||S.subnet||S.res||(LARGE&&S.sub))h+=`<div class="mu">Scope: ${esc(S.res?EP[S.res].name:S.subnet||(S.vnet?VN[S.vnet].name:T.subs.find(x=>x.id===S.sub).name))}. <a data-go="tenant:" style="color:var(--ac);cursor:pointer">Show all</a></div>`;
 return h+`<div id="recList">${recList()}</div><p class="mu">Click a row to animate the lookup on the topology.</p>`}
const spark=(i,c)=>{const p=[];for(let k=0;k<12;k++)p.push(`${k*5},${14-Math.round(6+5*Math.sin(k*.7+i*1.9)+2*Math.cos(k*1.7+i))}`);return `<svg width="60" height="16" viewBox="0 0 60 16"><polyline points="${p.join(' ')}" fill="none" stroke="${c}" stroke-width="1.5"/></svg>`};
function kpi(){const bl=ALLF.filter(x=>!x.tr.ok).length,fails=DNS.queries.filter(q=>q.fail!=null).length,hl=T.links.filter(l=>l.st==='Healthy').length,sh=SI.events.filter(e=>e.sev==='Critical'||e.sev==='High').length;
 const ru=REC.filter(r=>r.state==='up').length,K=[['Flows monitored',ALLF.length,'#4cc9f0',''],['DNS records up',ru+'/'+REC.length,ru<REC.length?'#ffb020':'#3ddc97','records'],['Blocked flows',bl,'#ff4d6d','issues'],['DNS failures',fails,'#ffb020','dns'],['Hybrid links healthy',hl+'/'+T.links.length,hl<T.links.length?'#ff4d6d':'#3ddc97','details'],['Standards violations',VIOL.length,VIOL.length?'#fb923c':'#3ddc97','policies'],['SIEM high or critical',sh,'#b388ff','siem']];
 $('#kpi').innerHTML=K.map(([l,v,c,tab],i)=>`<div class="k ${tab&&v&&v!=='0'?'alert':''}" style="--kc:${c}" ${tab?`data-go="tab:${tab}"`:''}><span>${l}</span><b>${v}</b>${spark(i,c)}</div>`).join('')}
let tk=0;function tick(){const it=SI.events.slice().sort((a,b)=>a.m-b.m);$('#ticker').innerHTML=[0,1].map(i=>it[(tk+i)%it.length]).map(e=>`<span style="border-color:${SEVC[e.sev]}"><b style="color:${SEVC[e.sev]}">●</b> ${ago(e.m)} · ${esc(e.title)}</span>`).join('')}
setInterval(()=>{tk++;tick()},6000);
const tabN=k=>k==='probes'?PROBES.filter(p=>probeStat(p).st!=='Healthy').length+'/'+PROBES.length:k==='apps'?APPS.length:k==='changes'?CHG.length:k==='rgflows'?rgFlows().length:k==='records'?REC.filter(r=>r.state==='up').length+'/'+REC.length:k==='issues'?ISS.length:k==='policies'?VIOL.length:k==='siem'?SI.events.length:null;

const TABS=[['details','Details'],['incident','Incident'],['apps','Applications'],['rgflows','RG flows'],['whatif','What-if'],['changes','Changes'],['probes','Probes'],['cost','Cost'],['trace','Trace'],['routes','Routes'],['dns','DNS'],['records','DNS records'],['policies','Standards'],['siem','SIEM'],['issues','Issues']];
function panel(){panel0();if(S.tab==='policies')excHandlers();if(S.tab==='cost')document.querySelectorAll('[data-cr]').forEach(i=>i.onchange=()=>{const v=parseFloat(i.value);if(!isNaN(v))S.cost[i.dataset.cr]=v;panel()});if(S.tab==='whatif')wiHandlers();if(S.tab==='incident'){const b=$('#incCopy');if(b)b.onclick=()=>{try{navigator.clipboard.writeText(incBrief()).catch(()=>{})}catch(e){}b.textContent='Copied'}}if(S.tab==='policies')polHandlers();if(S.tab==='records'){const q=$('#recQ');if(q)q.oninput=e=>{S.recQ=e.target.value;S.recN=40;$('#recList').innerHTML=recList()}}}
function panel0(){const vis=x=>(x[0]!=='rgflows'||S.rg)&&(x[0]!=='incident'||S.incident),btn=([k,l])=>`<button data-go="tab:${k}" class="${S.tab===k?'on':''}">${l}${tabN(k)!==null?` <span class="tn2">${tabN(k)}</span>`:''}</button>`,
 GR=[['Operate',['details','incident','apps','rgflows','changes','whatif']],['Troubleshoot',['trace','routes','dns','records','probes']],['Govern',['policies','siem','issues','cost']]];
 $('#tabs').innerHTML=GR.map(([g,ks])=>`<div class="tg2"><span>${g}</span>${TABS.filter(x=>ks.includes(x[0])&&vis(x)).map(btn).join('')}</div>`).join('');
 $('#pbody').innerHTML={details:detailsTab,incident:incTab,apps:appsTab,probes:probesTab,cost:costTab,whatif:wiTab,changes:chgTab,rgflows:rgTab,trace:traceTab,routes:routesTab,dns:dnsTab,issues:issuesTab,policies:polTab,siem:siemTab,records:recTab}[S.tab]();
 // tab-specific handlers
 const g=id=>$(id);
 if(S.tab==='trace'){pkInit('src',S.pkSel.src);pkInit('dst',S.pkSel.dst);g('#tGo').onclick=()=>{const k=g('#tPr').value,p=PP.find(x=>x[0]===k);runTrace(g('#tSrc').value,g('#tDst').value,p[1],p[2],k)};if(g('#tCopy'))g('#tCopy').onclick=()=>{const t=S.trace;try{navigator.clipboard.writeText(`Flow check: ${t.src.name} to ${t.dst.name} ${t.tp}/${t.port}\nResult: ${t.verdict}\n`+t.H.map(h=>`- ${h.title}: ${h.detail}`).join('\n')).catch(()=>{})}catch(e){}}}
 if(S.tab==='routes'){document.querySelectorAll('[data-rt]').forEach(c=>c.onchange=()=>{S.rtype[c.dataset.rt]=c.checked?1:0;panel()});
  g('#rGo').onclick=()=>{const ip=g('#rIp').value.trim(),sn=S.subnet||(S.vnet&&T.subnets.find(s=>s.vnet===S.vnet).name)||T.subnets[0].name;if(!/^\d+\.\d+\.\d+\.\d+$/.test(ip))return;const r=lookup(sn,ip);g('#rRes').innerHTML=`<div class="card">From <b>${sn}</b> to ${ip}: ${r?`<b>${r.src} ${r.prefix}</b> → ${r.nh}${r.nhName?' ('+esc(r.nhName)+')':''}`:'no route'}</div>`}}}
function runTrace(s,d,port,tp,k){S.traceIn={src:s,dst:d,k,port,tp};S.trace=trace(s,d,port,tp);S.dnsq='';S.vnet=S.subnet=S.res='';S.node='';S.tab='trace';render()}

// ---------- filters, layers, navigation ----------
function filters(){const opt=(a,sel,all)=>`<option value="">${all}</option>`+a.map(([v,l])=>`<option value="${v}" ${v===sel?'selected':''}>${l}</option>`).join('');
 const vn=T.vnets.filter(v=>(!S.sub||v.sub===S.sub)&&(!S.rg||v.rg===S.rg));
 $('#fSub').innerHTML=opt(T.subs.map(s=>[s.id,s.name]),S.sub,'All subscriptions');
 $('#fRg').innerHTML=opt([...new Set(T.vnets.filter(v=>!S.sub||v.sub===S.sub).map(v=>v.rg))].map(r=>[r,r]),S.rg,'All resource groups');
 $('#fVn').innerHTML=opt(vn.map(v=>[v.id,v.name]),S.vnet,'All VNets (tenant view)');
 $('#fSn').innerHTML=opt(S.vnet?T.subnets.filter(s=>s.vnet===S.vnet).map(s=>[s.name,s.name]):[],S.subnet,S.vnet?'All subnets':'Select a VNet');
 $('#fRs').innerHTML=opt(S.vnet?RS.filter(r=>SN[r.subnet].vnet===S.vnet&&(!S.subnet||r.subnet===S.subnet)).map(r=>[r.id,r.name]):[],S.res,S.vnet?'All resources':'Select a VNet');
 $('#layers').innerHTML=`<label>Layers</label>`+LAY.map(([k,l])=>`<button data-go="layer:${k}" class="${S.layers[k]?'on':''}">${l}</button>`).join('');
 $('#pf').innerHTML=Object.entries(PR).filter(([k])=>k!=='BLOCK').map(([k,p])=>`<label><input type="checkbox" data-pr="${k}" ${S.proto[k]?'checked':''}> <span style="width:16px;display:inline-block">${glyph(k)}</span>${p.n}</label>`).join('');
 document.querySelectorAll('[data-pr]').forEach(c=>c.onchange=()=>{S.proto[c.dataset.pr]=c.checked;render()});
 const parts=[['tenant:','Tenant']];if(LARGE&&S.sub)parts.push(['sub:'+S.sub,T.subs.find(x=>x.id===S.sub).name]);if(S.vnet)parts.push(['vnet:'+S.vnet,VN[S.vnet].name]);if(S.subnet)parts.push(['subnet:'+S.subnet,S.subnet]);if(S.res)parts.push(['res:'+S.res,EP[S.res].name]);
 if(S.detail)parts.push(['detail:1','Detailed view']);
 $('#crumb').innerHTML=parts.map(([a,l],i)=>i<parts.length-1?`<a data-go="${a}">${esc(l)}</a><span>›</span>`:`<b>${esc(l)}</b>`).join('');
 $('#tn').textContent=T.tenant;$('#fwb').textContent=FWV.vendor==='Azure Firewall'?'Azure Firewall tenant':'Palo Alto NVA tenant';$('#fwb').style.background=FWV.vendor==='Azure Firewall'?'#4cc9f0':'#ff9a5c'}
$('#fSub').onchange=e=>{S.sub=e.target.value;S.rg='';if(S.vnet&&S.sub&&VN[S.vnet].sub!==S.sub)S.vnet=S.subnet=S.res='';render()};
function setRg(v){S.rg=v;S.vnet=S.subnet=S.res=S.node='';S.trace=null;S.dnsq='';if(S.rg){const v0=T.vnets.find(x=>x.rg===S.rg);if(LARGE&&v0)S.sub=v0.sub;S.tab='rgflows'}else if(S.tab==='rgflows')S.tab='details';render()}
$('#fRg').onchange=e=>setRg(e.target.value);
$('#fVn').onchange=e=>{go('vnet:'+e.target.value)};$('#fSn').onchange=e=>{go(e.target.value?'subnet:'+e.target.value:'vnet:'+S.vnet)};$('#fRs').onchange=e=>{go(e.target.value?'res:'+e.target.value:(S.subnet?'subnet:'+S.subnet:'vnet:'+S.vnet))};
function go(a){const[t,v]=a.split(/:(.*)/s);
 if(t==='recf'){S.recF=v;S.recN=40;panel();return}
 if(t==='recmore'){S.recN+=60;panel();return}
 if(t==='detail'){S.detail=v==='1';render();return}
 if(t==='siem'){if(v.startsWith('node:')){const id=v.slice(5),e=SI.events.find(x=>x.node===id);S.layers.siem=true;S.evSel=e?e.id:null;S.evOpen=S.evSel;S.detail=false}else S.siemSrc=v;S.tab='siem';render();return}
 if(t==='evopen'){const id=+v;S.evOpen=S.evOpen===id?null:id;S.evSel=S.evOpen;S.detail=false;S.tab='siem';render();return}
 if(['tenant','vnet','node','trace','dnsq','issue'].includes(t))S.detail=false;
 if(t==='sub'){S.sub=v;S.rg='';S.vnet=S.subnet=S.res=S.node='';S.trace=null;S.dnsq='';S.detail=false;S.tab='details';render();return}
 if(t==='tenant'){S.app='';S.vnet=S.subnet=S.res=S.node='';S.trace=null;if(LARGE){S.sub='';S.rg=''}}
 else if(t==='vnet'){S.app='';if(!v){S.vnet=S.subnet=S.res='';S.node=''}else{S.vnet=v;S.subnet=S.res=S.node='';S.sub=VN[v].sub;S.rg=VN[v].rg;S.trace=null;S.dnsq=''}if(S.tab==='trace'||S.tab==='dns')S.tab='details'}
 else if(t==='subnet'){const[n,tab]=v.split('|');S.subnet=n;S.vnet=SN[n].vnet;S.res=S.node='';S.trace=null;S.dnsq='';S.tab=tab||'details';S.sub=VN[S.vnet].sub;S.rg=VN[S.vnet].rg}
 else if(t==='res'){S.app='';const e=EP[v];if(e.kind==='azure'){S.res=v;S.subnet=e.subnet;S.vnet=e.vnet;S.node='';S.trace=null;S.dnsq='';S.tab='details'}else{S.node=e.kind==='onprem'?e.site:'internet';S.vnet=S.subnet=S.res='';S.tab='details'}}
 else if(t==='node'){S.node=v;S.tab='details';S.vnet=S.subnet=S.res=''}
 else if(t==='back'){S.node=''}
 else if(t==='chg'){S.chg=+v;S.tab='changes'}
 else if(t==='app'){S.app=v;S.res='';S.tab='apps';S.blast=''}
 else if(t==='appres'){S.res=EP[v]&&EP[v].kind==='azure'?v:'';S.tab='details';if(!S.res){S.node=EP[v].kind==='onprem'?EP[v].site:'internet'}}
 else if(t==='view'){const x=VIEWS.find(z=>z.name===v);applyView(x&&x.v);return}
 else if(t==='viewcode'){applyView(decodeView(v));return}
 else if(t==='saveview'){saveView(v||'View '+(VIEWS.length+1));panel();return}
 else if(t==='at'){setAt(+v);tlbar()}
 else if(t==='live'){setAt(0);tlbar()}
 else if(t==='wi-rb'){S.wiF.type='rb';S.wiF.chg=v;wiRun();S.tab='whatif'}
 else if(t==='wi-discard'){wiDiscard(true)}
 else if(t==='blast'){S.blast=v}
 else if(t==='unblast'){S.blast=''}
 else if(t==='incident'){S.incident=!S.incident;S.tab=S.incident?'incident':'details';S.blast='';$('#incBtn').classList.toggle('on',S.incident)}
 else if(t==='rg'){setRg(v);return}
 else if(t==='nsg'){S.layers.nsg=true;const s=T.subnets.find(x=>x.nsg===v);if(s){go('subnet:'+s.name);return}}
 else if(t==='tab'){S.tab=v}
 else if(t==='layer'){S.layers[v]=!S.layers[v]}
 else if(t==='trace'){const[s,d,p,tp]=v.split('|'),k=(PP.find(x=>x[1]==+p&&x[2]===tp)||['custom'])[0];runTrace(s,d,+p,tp,k);return}
 else if(t==='dnsq'){S.dnsq=v;S.trace=null;S.vnet=S.subnet=S.res=S.node='';S.layers.dns=true;S.tab='dns'}
 else if(t==='issue'){const i=ISS.find(x=>x.id==v),a=i.act;if(a.trace){runTrace(a.trace[0],a.trace[1],a.trace[2],a.trace[3],(PP.find(x=>x[1]===a.trace[2])||['custom'])[0]);return}
  if(a.dnsq){go('dnsq:'+a.dnsq);return}if(a.link){go('node:'+a.link);return}if(a.subnet){go('subnet:'+a.subnet+'|'+(a.tab||'details'));S.layers.routes=true;render();return}}
 render()}
document.addEventListener('click',e=>{const ctl=e.target.closest('button,input,select,textarea,label');if(ctl&&!ctl.matches('[data-go]'))return;const el=e.target.closest('[data-go]');if(el){e.preventDefault();go(el.dataset.go)}});
$('#pause').onclick=()=>{paused=!paused;$('#pause').textContent=paused?'Play motion':'Pause motion';svg.parentElement.classList.toggle('paused',paused);document.body.classList.toggle('paused',paused)};
$('#lg').innerHTML=Object.entries(PR).map(([k,p])=>`<span>${glyph(k)}${p.n}</span>`).join('');

function render(){{const raw=evalPolicies().concat(ingViol());VIOL=raw.filter(v=>!excLive(excOf(v)));EXCV=raw.filter(v=>excLive(excOf(v)))}tlStatus();filters();if(S.app)appView();else if(S.vnet&&S.detail)scopeView();else tenantView();{const hh=+svg.getAttribute('viewBox').split(' ')[3];svg.style.height=hh>820?Math.round($('#cv').clientWidth*hh/1400)+'px':'100%'}svg.querySelectorAll('.g[data-go]').forEach(e=>{e.setAttribute('tabindex','0');e.setAttribute('role','button')});panel();kpi();tick();wallBox();syncHash()}
$('#user').innerHTML=esc(SAVED.role)+' · <a id="sw" style="color:#4cc9f0;cursor:pointer">Switch tenant</a>';$('#sw').onclick=()=>{try{sessionStorage.removeItem('nm')}catch(e){}location.reload()};
render();
tlbar();
$('#roleSel').innerHTML=Object.entries(ROLES).map(([k,v])=>`<option value="${k}">${v}</option>`).join('');$('#roleSel').onchange=e=>setRole(e.target.value);
$('#vcBtn').onclick=()=>{const c=viewCode();try{navigator.clipboard.writeText('view:'+c).catch(()=>{})}catch(e){}$('#vcBtn').textContent='Copied view code';setTimeout(()=>$('#vcBtn').textContent='Share view',1800)};
{const h=HASH0.match(/#v=(.+)/);const hv=h&&decodeView(h[1]);if(hv)applyView(hv);else setRole(roleOf(SAVED.role))}
setInterval(wallBox,30000);
$('#incBtn').onclick=()=>go('incident:');$('#kbtn').onclick=palOpen;
document.addEventListener('keydown',e=>{if((e.key==='Enter'||e.key===' ')&&$('#cmdk').hidden){const g=document.activeElement&&document.activeElement.closest&&document.activeElement.closest('svg [data-go]');if(g){e.preventDefault();go(g.dataset.go);return}}if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();palOpen();return}
 if($('#cmdk').hidden)return;const L=[...document.querySelectorAll('#cl .ci')];
 if(e.key==='Escape')palGo('');else if(e.key==='ArrowDown'){palI=Math.min(palI+1,L.length-1);palList();e.preventDefault()}else if(e.key==='ArrowUp'){palI=Math.max(palI-1,0);palList();e.preventDefault()}else if(e.key==='Enter'&&L[palI])palGo(L[palI].dataset.pal)});
$('#cq').oninput=()=>{palI=0;palList()};$('#cl').onclick=e=>{const c=e.target.closest('[data-pal]');if(c)palGo(c.dataset.pal)};$('#cmdk').onclick=e=>{if(e.target.id==='cmdk')palGo('')};
})();
