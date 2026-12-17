"""Phone features, end to end, against the real Bill Bex server and a real Postgres database.

An owner and an employee (two browsers). Checks: phone alerts reach the push service; an employee asks for a discount,
the owner approves, and the employee's screen goes on by itself; a return is refused without approval and saved with one;
clock in by location is enforced by the server; the member card link opens the card.

Run:  DATABASE_URL=postgres://... python tests/phone_test.py   (needs openssl, Playwright + Chromium)
"""
import http.server, json, os, ssl, subprocess, sys, tempfile, threading, time, urllib.request
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = os.environ.get('PHONE_TEST_PORT', '3996')
BASE = f'http://127.0.0.1:{PORT}'
PUSH_PORT = 18443
SHOP_PORT = 18444
results, pushes, shop = [], [], []


def check(name, ok, info=''):
    results.append((name, bool(ok)))
    print(('PASS ' if ok else 'FAIL ') + name + ('' if ok else '  ->  ' + str(info)[:600]))


def wait(fn, secs=15):
    end = time.time() + secs
    while time.time() < end:
        try:
            v = fn()
            if v: return v
        except Exception: pass
        time.sleep(0.3)
    return None


class Push(http.server.BaseHTTPRequestHandler):  # a stand-in for Apple's or Google's push service
    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0); body = self.rfile.read(n)
        pushes.append({'path': self.path, 'enc': self.headers.get('Content-Encoding'), 'auth': (self.headers.get('Authorization') or '')[:6], 'n': len(body)})
        self.send_response(201); self.end_headers()
    def log_message(self, *a): pass


class Shop(http.server.BaseHTTPRequestHandler):  # a stand-in for the Shopify Admin GraphQL API
    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0); j = json.loads(self.rfile.read(n) or b'{}'); q = j.get('query', ''); v = j.get('variables') or {}
        if self.headers.get('X-Shopify-Access-Token') != 'test-token': out, code = {'errors': 'bad token'}, 401
        elif 'shop {' in q: out, code = {'data': {'shop': {'name': 'Test shop'}}}, 200
        elif 'locations(' in q: out, code = {'data': {'locations': {'nodes': [{'id': 'gid://shopify/Location/77', 'name': 'Main shop'}]}}}, 200
        elif 'productSet' in q:
            shop.append({'k': 'set', 'path': self.path, 'v': v}); pid = (v.get('id') or {}).get('id') or 'gid://shopify/Product/%d' % (900 + len(shop))
            out, code = {'data': {'productSet': {'product': {'id': pid, 'variants': {'nodes': [{'id': 'gid://shopify/ProductVariant/1', 'inventoryItem': {'id': 'gid://shopify/InventoryItem/5'}}]}}, 'userErrors': []}}}, 200
        elif 'inventorySetQuantities' in q: shop.append({'k': 'inv', 'v': v, 'idem': '@idempotent' in q}); out, code = {'data': {'inventorySetQuantities': {'userErrors': []}}}, 200
        else: out, code = {'errors': [{'message': 'unknown'}]}, 200
        b = json.dumps(out).encode(); self.send_response(code); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass


def push_server():
    d = tempfile.mkdtemp()
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', d + '/k.pem', '-out', d + '/c.pem', '-days', '1', '-subj', '/CN=127.0.0.1'], check=True, capture_output=True)
    s = http.server.ThreadingHTTPServer(('127.0.0.1', PUSH_PORT), Push)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(d + '/c.pem', d + '/k.pem'); s.socket = ctx.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    if not os.environ.get('DATABASE_URL'):
        print('FAIL DATABASE_URL is not set'); sys.exit(1)
    ps = push_server()
    ss = http.server.ThreadingHTTPServer(('127.0.0.1', SHOP_PORT), Shop); threading.Thread(target=ss.serve_forever, daemon=True).start()
    env = {**os.environ, 'PORT': PORT, 'PGSSL': 'off', 'PUSH_ALLOW_LOCAL': '1', 'NODE_ENV': 'test', 'NODE_TLS_REJECT_UNAUTHORIZED': '0', 'SHOPIFY_TEST_URL': f'http://127.0.0.1:{SHOP_PORT}', 'PUBLIC_URL': 'https://billbex.test'}
    srv = subprocess.Popen(['node', os.path.join(ROOT, 'server.js')], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(60):
            try:
                if urllib.request.urlopen(BASE + '/healthz', timeout=2).status == 200: break
            except Exception: time.sleep(0.5)
        with sync_playwright() as p:
            b = p.chromium.launch(); errs = []
            ca, cb = b.new_context(viewport={'width': 1280, 'height': 900}), b.new_context(viewport={'width': 390, 'height': 844}, is_mobile=True, has_touch=True)
            A, E = ca.new_page(), cb.new_page()
            for pg in (A, E): pg.on('pageerror', lambda e: errs.append(str(e))); pg.on('dialog', lambda d: d.accept())
            A.goto(BASE + '/pos'); A.wait_for_selector('#sn0', timeout=30000)
            A.fill('#sn0', 'Owner'); A.fill('#sp0', '246813'); A.fill('#sp1', '246813'); A.click('text=Create admin account')
            check('Owner signed in', wait(lambda: A.evaluate("srvOn()&&!!stok&&!!me"), 30))
            r = A.evaluate("""async()=>{const r=await api('POST','/api/users',{op:'add',n:'Ama',role:'employee',pin:'13579'});
              const id=Math.max(0,...S.products.map(x=>x.id))+1;S.products.push({id,name:'Phone test item',cat:'Tests',base:10,cost:4,bc:[],pk:[],L:{},tags:[],na:1});S.locs.forEach(l=>{S.products[S.products.length-1].L[l.id]={price:10,stock:20}});
              S.cust['5550002222']={nm:'Card Test',pts:40,spent:0,visits:0,mc:'CARDTST1'};norm();save();window.TID=id;return r.ok}""")
            check('Employee added', r)
            wait(lambda: A.evaluate("OBX.length===0&&!pushing"), 20)
            tid = A.evaluate('TID')

            # owner turns alerts on (a subscription to the stand-in push service)
            r = A.evaluate("""async(port)=>{const k=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']),raw=new Uint8Array(await crypto.subtle.exportKey('raw',k.publicKey)),
              b64=u=>btoa(String.fromCharCode(...u)).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,''),auth=b64(crypto.getRandomValues(new Uint8Array(16)));
              const key=await api('POST','/api/alerts',{a:'key'});const s=await api('POST','/api/alerts',{a:'sub',sub:{endpoint:'https://127.0.0.1:'+port+'/push/owner',keys:{p256dh:b64(raw),auth}},kinds:['appr','ret','drawer','cash','day','low']});
              const bad=await api('POST','/api/alerts',{a:'sub',sub:{endpoint:'https://evil.example.com/x',keys:{p256dh:b64(raw),auth}}});
              const t=await api('POST','/api/alerts',{a:'test',ep:'https://127.0.0.1:'+port+'/push/owner'});return{pub:!!key.j.pub,sub:s.j,bad:bad.j,test:t.j}}""", PUSH_PORT)
            check('Alerts turn on; other addresses are refused', r['pub'] and r['sub'].get('ok') and r['bad'].get('error'), r)
            check('Test alert reaches the push service, encrypted and signed', wait(lambda: len(pushes) >= 1) and pushes[0]['enc'] == 'aes128gcm' and pushes[0]['auth'] == 'vapid ', pushes)

            # employee signs in on a phone
            E.goto(BASE + '/pos'); E.wait_for_selector('#lock', timeout=30000); time.sleep(1)
            E.evaluate("lk.pin='13579';lkGo()")
            check('Employee signed in on the phone', wait(lambda: E.evaluate("!!me&&me.n==='Ama'&&!!stok"), 20))
            wait(lambda: E.evaluate("S.products.some(p=>p.id===%d)" % tid), 20)

            # discount: ask, owner approves, the phone goes on by itself
            n0 = len(pushes)
            E.evaluate("cart=[];add(%d,2);window.OKD=0;apAsk('disc','10%% off a $20 sale',{dt:'%%',dv:10,amt:20},a=>{window.OKD=a.by;disc={type:'%%',val:10,ap:a.by}})" % tid)
            check('Owner gets an alert for the request', wait(lambda: len(pushes) > n0), pushes[n0:])
            r = A.evaluate("""async()=>{await apList();const x=(APL||[]).find(x=>x.st==='wait'&&x.k==='disc');if(!x)return{none:APL};const a=await api('POST','/api/appr',{a:'ans',id:x.id,ok:1,note:'ok'});
              const again=await api('POST','/api/appr',{a:'ans',id:x.id,ok:0});return{a:a.j,again:again.j}}""")
            check('Owner approves; a second answer is refused', r.get('a', {}).get('st') == 'ok' and r.get('again', {}).get('error'), r)
            check("The employee's screen goes on with the approved discount", wait(lambda: E.evaluate("window.OKD==='Owner'&&disc.val===10"), 10), E.evaluate("({OKD:window.OKD,disc})"))
            r = E.evaluate("""async()=>{const no=S.receiptNo+1;payModal();const t=$('#tend');if(t)t.value=calc(curEbt()).total;finish();try{closeM()}catch(e){}const s=S.sales.find(x=>x.no===no);return{dap:s&&s.dap,d:s&&s.d}}""")
            check('The sale keeps who approved the discount', r['dap'] == 'Owner' and r['d'] == 2, r)
            wait(lambda: E.evaluate("OBX.length===0&&!pushing"), 20)

            # returns: refused without approval, saved with it
            sell = "()=>{cart=[];disc={type:'%%',val:0};add(%d,1);const no=S.receiptNo+1;payModal();const t=$('#tend');if(t)t.value=calc(curEbt()).total;finish();try{closeM()}catch(e){}return no}" % tid
            n1 = E.evaluate(sell); n2 = E.evaluate(sell)
            wait(lambda: E.evaluate("OBX.length===0&&!pushing"), 20)
            E.evaluate("no=>{const s=S.sales.find(x=>x.no===no);s.returns=[{at:Date.now(),by:'Ama',lines:[{id:%d,name:'x',price:10,qty:1}],amt:10,tax:0,m:'cash',restock:1}];save()}" % tid, n1)
            wait(lambda: E.evaluate("OBX.length===0&&!pushing"), 20)
            E.evaluate("no=>{window.OKR=0;retModal(no)}", n2)
            asked = wait(lambda: E.evaluate("APW&&APW.k==='ret'&&APW.id"), 10)
            r = A.evaluate("""async()=>{for(let i=0;i<20;i++){await apList();const x=(APL||[]).find(x=>x.st==='wait'&&x.k==='ret');if(x)return(await api('POST','/api/appr',{a:'ans',id:x.id,ok:1})).j;await new Promise(r=>setTimeout(r,500))}return{none:APL}}""")
            check('Owner approves the return', r.get('st') == 'ok', r)
            ok = wait(lambda: E.evaluate("!!document.querySelector('#layer .modal')&&/Return items from/.test(document.querySelector('#layer').innerText)"), 10)
            check('The return screen opens on the phone once approved', ok)
            E.evaluate("no=>{const s=S.sales.find(x=>x.no===no);RT={no,q:{0:1},m:'cash',rs:1};retSave(s,10);try{closeM()}catch(e){}}", n2)
            wait(lambda: E.evaluate("OBX.length===0&&!pushing"), 20); time.sleep(1)
            r = A.evaluate("""async(nos)=>{const r=await api('GET','/api/docs?since=0');const all=[];(r.j.docs||[]).forEach(d=>{if(/^pos_S_/.test(d.id))Object.values(d.data.sales||{}).forEach(s=>all.push(s))});
              const a=all.find(s=>s.no===nos[0]),b=all.find(s=>s.no===nos[1]),L=(r.j.docs||[]).find(d=>d.id==='pos_L_'+S.locs[0].id);return{a:(a&&a.returns||[]).length,b:(b&&b.returns||[]).map(x=>({by:x.by,ap:x.ap})),stock:L&&L.data.stock[TID]}}""", [n1, n2])
            check('A return without approval is not saved', r['a'] == 0, r)
            check('The approved return is saved, with who approved it', r['b'] == [{'by': 'Ama', 'ap': 'Owner'}], r)
            check('The returned item goes back in stock (20 - 2 - 2 + 1 = 17)', r['stock'] == 17, r)

            # clock in by location, checked by the server
            A.evaluate("()=>{S.locs[0].geo={lat:47.6,lng:-122.3,r:150,m:'block'};save()}")
            wait(lambda: A.evaluate("OBX.length===0&&!pushing"), 20)
            wait(lambda: E.evaluate("!!(S.locs[0].geo)"), 20)
            E.evaluate("()=>{const t=Date.now();TC()['geoaway1']={by:'Ama',loc:S.locs[0].id,in:t,d:dkey(t)};save()}")
            wait(lambda: E.evaluate("OBX.length===0&&!pushing"), 20)
            r1 = A.evaluate("async()=>{const r=await api('GET','/api/docs?since=0');return (r.j.docs||[]).filter(d=>/^pos_T_/.test(d.id)).some(d=>d.data.sh&&d.data.sh.geoaway1)}")
            E.evaluate("()=>{delete TC()['geoaway1'];const t=Date.now();TC()['geonear1']={by:'Ama',loc:S.locs[0].id,in:t,d:dkey(t),g:{lat:47.6004,lng:-122.3,acc:12}};save()}")
            wait(lambda: E.evaluate("OBX.length===0&&!pushing"), 20)
            r2 = A.evaluate("async()=>{const r=await api('GET','/api/docs?since=0');let g=null;(r.j.docs||[]).filter(d=>/^pos_T_/.test(d.id)).forEach(d=>{if(d.data.sh&&d.data.sh.geonear1)g=d.data.sh.geonear1.g});return g}")
            check('Server refuses a phone clock-in with no location when the store asks for it', r1 is False, r1)
            check('Server accepts it at the store and keeps the distance', r2 and r2.get('ok') == 1 and r2.get('d', 999) < 100 and 'lat' not in r2, r2)

            # member card on the phone
            r = A.evaluate("""async()=>{const r=await api('POST','/api/cardlink',{mc:'CARDTST1'});const u=r.j.url||'';const page=await fetch(u.replace(/^https?:\\/\\/[^/]+/,'')).then(x=>x.text());
              const bad=await fetch('/card?t=nope').then(x=>x.status);const man=await fetch(u.replace(/^https?:\\/\\/[^/]+/,'').replace('/card?','/card/manifest?')).then(x=>x.json());return{u,ok:/BBMCARDTST1/.test(page)&&/40<\\/div><small>points/.test(page),bad,man:man.display}}""")
            check('Member card link opens the card with its barcode and points', r['ok'] and r['bad'] == 404 and r['man'] == 'standalone', r)

            # the till's alerts reach the owner
            n3 = len(pushes); E.evaluate("alNote('ret','Refund $5 on #1','test')")
            check('A refund alert from the phone reaches the owner', wait(lambda: len(pushes) > n3))
            check('Today opens for the owner', A.evaluate("setView('today');/Sales so far/.test($('#app').innerHTML)"))

            # separate sign-ins: staff PINs only on store tills
            A.evaluate("()=>{S.pinOnly=1;save()}"); wait(lambda: A.evaluate("OBX.length===0&&!pushing"), 20)
            r = A.evaluate("""async()=>{const d=await api('GET','/api/dev');const x=(d.j.devs||[]).filter(v=>!v.me);for(const v of x)await api('POST','/api/dev/edit',{id:v.id,remove:1});return x.length}""")
            check('The phone (linked as a till when it first signed in) is removed from Devices', r >= 1, r)
            r = E.evaluate("""async()=>{const old=stok;const a=await fetch('/api/docs?since=0',{headers:{Authorization:'Bearer '+old}}).then(r=>r.status);
              const l=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pin:'13579'})});const st=await fetch('/api/status').then(x=>x.json());return{a,l:l.status,j:await l.json(),st:{pinOnly:st.pinOnly,dev:st.dev},DEV,stok:!!stok}}""")
            check('Removing it from Devices signs it out', r['a'] == 401, r)
            check('PINs only on tills: a PIN is refused on it, with a clear message', r['l'] == 403 and r['j'].get('till') == 1 and 'tills' in r['j'].get('error', ''), r)
            r = A.evaluate("async()=>{const c=await api('POST','/api/dev/code',{loc:S.locs[0].id});const d=await api('GET','/api/docs?since=0');return{code:c.j.code,owner:d.status}}")
            check('The owner (signed in when setting up) stays signed in', r['owner'] == 200, r)
            r = E.evaluate("""async(code)=>{const k=await fetch('/api/link',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code,name:'Ama phone'})}).then(x=>x.json());
              DEV=k.dev;const l=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pin:'13579'})});const j=await l.json();window.T2=j.token;
              const d=await fetch('/api/docs?since=0',{headers:{Authorization:'Bearer '+j.token}}).then(r=>r.status);return{linked:!!k.dev,l:l.status,d}}""", r['code'])
            check('Once the phone is linked as a till, the PIN works', r['linked'] and r['l'] == 200 and r['d'] == 200, r)
            r = A.evaluate("""async()=>{const a=await api('GET','/api/audit');const x=(a.j.sessions||[]).find(s=>s.n==='Ama');if(!x)return{none:a.j.sessions};const o=await api('POST','/api/logout-one',{id:x.id});return{dev:x.dev,kind:x.kind,out:o.j.n}}""")
            check('Signed-in devices shows the till and PIN, and Sign out works', r.get('dev') == 'Ama phone' and r.get('kind') == 'pin' and r.get('out') == 1, r)
            r = E.evaluate("fetch('/api/docs?since=0',{headers:{Authorization:'Bearer '+window.T2}}).then(r=>r.status)")
            check('The signed-out device is really signed out', r == 401, r)
            A.evaluate("()=>{S.pinOnly=0;save()}")

            # tills keep the last 120 days; older days come from the server when needed
            r = A.evaluate("""async()=>{const d=new Date();d.setHours(12,0,0,0);d.setDate(d.getDate()-200);const k=dkey(d.getTime()),loc=S.locs[0].id;
              const sale={id:'oldsale1',no:7777,at:d.getTime(),lines:[{id:TID,name:'Phone test item',price:5,qty:1,n:5}],sub:5,d:0,tax:0,total:5,method:'cash',tendered:5,change:0,cashier:'Owner',loc};
              const p=await api('POST','/api/push',{ops:[{id:'pos_S_'+loc+'_'+k,merge:{sales:{oldsale1:sale}}}]});
              const withD=await api('GET','/api/docs?since=0&days=120'),all=await api('GET','/api/docs?since=0');const has=x=>(x.j.docs||[]).some(d=>d.id==='pos_S_'+loc+'_'+k);
              await srvLoad(true);const before=!!S.sales.find(x=>x.no===7777);setView('reports');setRange(k,k);
              for(let i=0;i<30&&!S.sales.find(x=>x.no===7777);i++)await new Promise(r=>setTimeout(r,300));const report=!!S.sales.find(x=>x.no===7777);
              await srvLoad(true);const gone=!S.sales.find(x=>x.no===7777);const f=await saleFetch(7777);setView('sell');
              return{push:p.ok,withD:has(withD),all:has(all),before,report,gone,fetched:!!f}}""")
            check('Starting up, a till gets only the last 120 days of sales', r['push'] and r['all'] and not r['withD'] and not r['before'], r)
            check('A report for an older day loads it from the server', r['report'], r)
            check('A receipt from before then is found for a return', r['gone'] and r['fetched'], r)

            # a till whose link is gone is noted, and an admin can link this device without a code
            r = E.evaluate("new Promise(ok=>{const x=new XMLHttpRequest();x.open('GET','/api/status');x.setRequestHeader('x-bb-dev','cd'.repeat(32));x.onload=()=>{const j=JSON.parse(x.responseText);ok({lost:j.lost,setup:j.setup})};x.send()})")
            r2 = A.evaluate("async()=>{const d=await api('GET','/api/dev');return{lost:(d.j.lost||[]).length,linked:d.j.thisLinked,kinds:(d.j.devs||[]).map(x=>x.kind)}}")
            check('A till with a lost link still signs in, and Devices shows it happened', r.get('lost') == 1 and r.get('setup') and r2['lost'] >= 1, [r, r2])

            # staff tasks and customer accounts, checked by the server (the phone is signed in again as a till)
            r = E.evaluate("""async()=>{const l=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pin:'13579'})}).then(x=>x.json());stok=l.token;me=l.me;return !!l.token}""")
            A.evaluate("""()=>{S.tasks={tama1:{n:'Clean the counter',who:'Ama',loc:'',rep:'',due:'',ph:1,ap:1,log:{}},town1:{n:'Owner job',who:'Owner',loc:'',rep:'',due:'',ph:0,ap:0,log:{}}};S.cust['5550002222'].ha={on:1,lim:50};S.haOn=1;S.qpOn=1;S.rset={...(S.rset||{}),ha:['Ama']};save()}""")
            wait(lambda: A.evaluate("OBX.length===0&&!pushing"), 20)
            wait(lambda: E.evaluate("!!(S.tasks&&S.tasks.tama1)&&!!(S.cust['5550002222']&&S.cust['5550002222'].ha)&&S.haOn===1&&rsHas('ha','Ama')"), 25)
            r = E.evaluate("""async()=>{const c=document.createElement('canvas');c.width=400;c.height=300;c.getContext('2d').fillRect(0,0,400,300);TKD={k:'tama1',img:c.toDataURL('image/jpeg',.7)};await tkSave();try{closeM()}catch(e){}
              S.tasks.town1.log={once:{by:'Ama',at:Date.now(),st:'done'}};save();
              cart=[];disc={type:'%',val:0};cust='5550002222';add(S.products.find(p=>p.name==='Phone test item').id,1);payModal();haPay();finish();try{closeM()}catch(e){}return S.sales[S.sales.length-1].pays}""")
            wait(lambda: E.evaluate("OBX.length===0&&!pushing"), 20); time.sleep(1)
            r2 = A.evaluate("""async()=>{const d=await api('GET','/api/docs?since=0');const T=(d.j.docs||[]).find(x=>x.id==='pos_tasks'),C=(d.j.docs||[]).find(x=>x.id==='pos_cust');const t=T&&T.data.t;
              const x=t&&t.tama1&&t.tama1.log&&t.tama1.log.once;let img=0;if(x&&x.img)img=await fetch('/api/taskimg?id='+x.img,{headers:{Authorization:'Bearer '+stok}}).then(r=>r.headers.get('content-type'));
              const cu=C&&Object.values(C.data.cust||{}).find(c=>c.mc==='CARDTST1');const ai=await api('POST','/api/ai/item',{img:'A'.repeat(200)});
              return{done:x&&x.st,by:x&&x.by,img,other:!!(t&&t.town1&&t.town1.log&&t.town1.log.once),hab:cu&&cu.hab,ai:ai.status}}""")
            check("Tasks: an employee marks their task done with a photo; the owner can see the photo", r2['done'] == 'done' and r2['by'] == 'Ama' and r2['img'] == 'image/jpeg', r2)
            check("Tasks: an employee can't mark someone else's task done", r2['other'] is False, r2)
            check('Account: a sale on account from the phone adds to what the customer owes on the server', r and r[0]['m'] == 'acct' and abs((r2['hab'] or 0) - r[0]['a']) < .01, [r, r2])
            check('Quick photo add answers properly even when AI is not set up', r2['ai'] in (200, 400), r2)
            # Shopify: connect, pick the location, sync an item; the employee can't use it
            r0 = A.evaluate("async()=>(await api('POST','/api/shopify',{a:'connect',shop:'bb-test.myshopify.com',token:'test-token'})).j")
            check('Shopify: refused while it is turned off in Settings', 'Turn Shopify on' in (r0.get('error') or ''), r0)
            r = A.evaluate("""async()=>{const p=S.products.find(p=>p.name==='Phone test item');p.web=1;p.ch=['shopify'];p.img=p.img||'abc';S.shopOn=1;S.valOn=1;save();await new Promise(r=>setTimeout(r,200));await (async()=>{for(let i=0;i<50&&(OBX.length||pushing);i++)await new Promise(r=>setTimeout(r,200))})();await new Promise(r=>setTimeout(r,200));
              const k=await api('POST','/api/shopify',{a:'connect',shop:'nope.example.com',token:'test-token'});
              const c=await api('POST','/api/shopify',{a:'connect',shop:'https://bb-test.myshopify.com/admin',token:'test-token'});const l=await api('POST','/api/shopify',{a:'locations'});
              const st=await api('POST','/api/shopify',{a:'set',loc:CUR,sloc:l.j.locs[0].id,slocName:l.j.locs[0].name});const s0=await api('POST','/api/shopify',{a:'status'});
              return{bad:k.j.error,c:c.j,locs:l.j.locs,set:st.j,status:s0.j,stock:(p.L[CUR]||{}).stock,id:p.id}}""")
            check('Shopify: a wrong shop address is refused; the right one connects; locations come from Shopify', r['bad'] and r['c'].get('ok') and r['locs'][0]['name'] == 'Main shop' and r['set'].get('ok'), r)
            check('Shopify: the access token never comes back to the browser', 'test-token' not in json.dumps(r['status']) and r['status'].get('shop') == 'bb-test.myshopify.com', r['status'])
            wait(lambda: A.evaluate("OBX.length===0&&!pushing"), 20); time.sleep(1)
            r2 = A.evaluate("async()=>(await api('POST','/api/shopify',{a:'sync'})).j")
            r['stock'] = A.evaluate("async id=>{const d=await api('GET','/api/docs?since=0');const L=(d.j.docs||[]).find(x=>x.id==='pos_L_'+CUR);return L&&L.data.stock[id]}", r['id'])
            sets = [x for x in shop if x['k'] == 'set']; invs = [x for x in shop if x['k'] == 'inv']
            inp = sets[-1]['v']['input'] if sets else {}
            check('Shopify: sync sends the item with its price, SKU and picture', r2.get('last', {}).get('ok') and len(sets) == 1 and inp.get('status') == 'ACTIVE' and inp['variants'][0]['sku'] == 'POS-%d' % r['id'] and inp['files'][0]['originalSource'].startswith('https://billbex.test/img/') and '/admin/api/' in sets[0]['path'], [r2, sets[-1:] ])
            check('Shopify: stock is set at the chosen location, once', len(invs) == 1 and invs[0]['idem'] and invs[0]['v']['input']['quantities'][0]['locationId'] == 'gid://shopify/Location/77' and invs[0]['v']['input']['quantities'][0]['quantity'] == r['stock'], invs)
            r3 = A.evaluate("async()=>(await api('POST','/api/shopify',{a:'sync'})).j")
            check('Shopify: nothing changed, so nothing is sent again', r3['last']['same'] == 1 and r3['last']['sent'] == 0 and len([x for x in shop if x['k'] == 'set']) == 1, r3)
            A.evaluate("()=>{const p=S.products.find(p=>p.name==='Phone test item');p.ch=[];save()}"); wait(lambda: A.evaluate("OBX.length===0&&!pushing"), 20); time.sleep(1)
            r4 = A.evaluate("async()=>(await api('POST','/api/shopify',{a:'sync'})).j"); sets = [x for x in shop if x['k'] == 'set']
            check('Shopify: an item taken off Shopify is set to draft there, not deleted', r4['last']['drafts'] == 1 and sets[-1]['v']['input']['status'] == 'DRAFT' and sets[-1]['v']['id']['id'].startswith('gid://shopify/Product/'), [r4, sets[-1:]])
            r5 = E.evaluate("async()=>(await api('POST','/api/shopify',{a:'status'})).status")
            check('Shopify: employees are refused', r5 == 403, r5)
            check('Stock value: the server keeps a daily value per store', wait(lambda: A.evaluate("async()=>{const d=await api('GET','/api/docs?since=0');const v=(d.j.docs||[]).find(x=>x.id==='pos_valh');const t=v&&v.data.d&&Object.values(v.data.d).pop();return !!(t&&t[CUR]&&t[CUR].v>0)}"), 70))
            # smart tasks through the real server: an employee's count is checked, and the recount goes to someone else
            A.evaluate("""()=>{const p=S.products.find(p=>p.name==='Phone test item');(p.L[CUR]=p.L[CUR]||{}).stock=6;S.at={on:1,cnt:{on:1,n:3,per:1}};save()}""")
            day = A.evaluate("dkey(Date.now())")
            task = wait(lambda: A.evaluate("""async()=>{const d=await api('GET','/api/docs?since=0');const t=((d.j.docs||[]).find(x=>x.id==='pos_tasks')||{data:{t:{}}}).data.t;const k=Object.keys(t).find(k=>k.startsWith('a_cnt_'));return k?{k,t:t[k]}:null}"""), 60)
            check('Smart tasks: the server makes a stock count task for the store', task and len(task['t']['it']) >= 1 and task['t']['g'] == 'cnt', task)
            if task:
                k = task['k']
                ok = wait(lambda: E.evaluate("k=>!!TK()[k]", k), 30)
                r = E.evaluate("""async k=>{const t=TK()[k];tkDo(k);t.it.forEach(id=>{const e=$('#tkc_'+id);if(e)e.value='0'});await tkSave();await new Promise(r=>setTimeout(r,300));return{mine:tkMine(t),log:t.log}}""", k)
                res = wait(lambda: A.evaluate("""async k=>{const d=await api('GET','/api/docs?since=0');const t=((d.j.docs||[]).find(x=>x.id==='pos_tasks')||{data:{t:{}}}).data.t;const x=Object.values(t[k].log||{})[0];const rc=Object.entries(t).find(([j,v])=>v.g==='rc');return x&&x.res&&rc?{x,rc:rc[1],rk:rc[0]}:null}""", k), 40)
                check('Smart tasks: the employee\'s count reaches the server and is checked; what was off goes to a recount by someone else', ok and res and res['x']['by'] == 'Ama' and res['rc']['not'] == 'Ama' and len(res['rc']['it']) >= 1, [r, res])
                if res:
                    wait(lambda: E.evaluate("k=>!!TK()[k]", res['rk']), 20)
                    E.evaluate("""k=>{const t=TK()[k];t.log={[t.due]:{by:me.n,at:Date.now(),st:'done',cnt:Object.fromEntries(t.it.map(i=>[i,0]))}};save()}""", res['rk']); time.sleep(3)
                    r2 = A.evaluate("""async k=>{const d=await api('GET','/api/docs?since=0');const t=((d.j.docs||[]).find(x=>x.id==='pos_tasks')||{data:{t:{}}}).data.t;return t[k]&&t[k].log||null}""", res['rk'])
                    check('Smart tasks: the same employee can\'t do the recount of their own count', r2 == {}, r2)
            A.evaluate("()=>{S.at={};save()}")
            check('No JavaScript errors', not errs, errs[:3])
            b.close()
    finally:
        srv.terminate(); ps.shutdown(); ss.shutdown()
        try: out = srv.communicate(timeout=5)[0].decode(errors='replace')
        except Exception: out = ''
        if any(not ok for _, ok in results): print(out[-3000:])
    failed = [n for n, ok in results if not ok]
    print(f'\n{len(results) - len(failed)} of {len(results)} phone checks passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
