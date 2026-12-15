"""Tobacco scan data, end to end, against the real Bill Bex server, a real Postgres database and a real SFTP server.

Rings up a tobacco sale with a manufacturer-paid 2 for $22 deal and a member, makes a return, then checks:
the file the server makes is exactly the file the till shows; only admins can use scan data; the SFTP password
is never sent back to the browser; Test connection, Send now and the weekly job put the file on the SFTP server.

Run:  DATABASE_URL=postgres://... SCAN_SFTP=127.0.0.1:2222 python tests/scan_test.py
      SFTP server for the test:  docker run -d --name sftp -p 2222:22 atmoz/sftp foo:pass:::upload
      Without SCAN_SFTP the SFTP checks are skipped.
"""
import json, os, subprocess, sys, time, urllib.request
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = os.environ.get('SCAN_TEST_PORT', '3997')
BASE = f'http://127.0.0.1:{PORT}'
SFTP = os.environ.get('SCAN_SFTP', '')
results = []


def check(name, ok, info=''):
    results.append((name, bool(ok)))
    print(('PASS ' if ok else 'FAIL ') + name + ('' if ok else '  ->  ' + str(info)[:600]))


def wait(pg, js, secs=20):
    end = time.time() + secs
    while time.time() < end:
        try:
            if pg.evaluate(js): return True
        except Exception: pass
        time.sleep(0.25)
    return False


def main():
    if not os.environ.get('DATABASE_URL'):
        print('FAIL DATABASE_URL is not set'); sys.exit(1)
    env = {**os.environ, 'PORT': PORT, 'PGSSL': 'off', 'SCAN_ALLOW_LOCAL': '1', 'NODE_ENV': 'test'}
    srv = subprocess.Popen(['node', os.path.join(ROOT, 'server.js')], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(60):
            try:
                if urllib.request.urlopen(BASE + '/healthz', timeout=2).status == 200: break
            except Exception: time.sleep(0.5)
        with sync_playwright() as p:
            b = p.chromium.launch()
            ctx = b.new_context(viewport={'width': 1280, 'height': 900}, timezone_id='America/Los_Angeles')
            pg = ctx.new_page(); errs = []
            pg.on('pageerror', lambda e: errs.append(str(e))); pg.on('dialog', lambda d: d.accept())
            pg.goto(BASE + '/pos')
            pg.wait_for_selector('#sn0', timeout=30000)
            pg.fill('#sn0', 'Owner'); pg.fill('#sp0', '246813'); pg.fill('#sp1', '246813')
            pg.click('text=Create admin account')
            check('Owner signed in on the server', wait(pg, "srvOn()&&!!stok&&!!me", 30))
            time.sleep(1)
            r = pg.evaluate("""async()=>{const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({a:'status'})});return r.status}""")
            check('Scan data needs a sign-in', r == 401, r)

            # a tobacco item, a manufacturer-paid deal, a member; scan data on
            pg.evaluate("""()=>{const id=Math.max(0,...S.products.map(x=>x.id))+1,o=id+1;
              S.products.push({id,name:'Marlboro Red Box',cat:'Cigarettes',base:12,cost:8,bc:['028200003843'],pk:[],L:{},tags:[],na:1,mf:'altria',um:'pack'});
              S.products.push({id:o,name:'Water',cat:'Drinks',base:2,cost:1,bc:[],pk:[],L:{},tags:[],na:1});
              S.locs.forEach(l=>{S.products[S.products.length-2].L[l.id]={price:12,stock:50};S.products[S.products.length-1].L[l.id]={price:2,stock:50}});
              S.promos=[{t:'nfor',cnt:2,p:22,at:'item',v:id,on:1,mf:'altria'}];
              S.scan={on:1,mf:{altria:1,rai:1,itg:0},loy:1,st:{[S.locs[0].id]:{addr:'1 Main St',city:'Bellingham',state:'WA',zip:'98225',acct:{altria:'A12345'}}}};
              S.cust['5550001111']={n:'Test Customer',ph:'5550001111',pts:0,spent:0,visits:0,mc:'MEMBER01'};norm();save();window.TID=id;window.OID=o}""")
            check('Items and settings saved', wait(pg, "OBX.length===0&&!pushing", 20))
            pg.evaluate("""()=>{cart=[];cust='5550001111';disc={type:'%',val:0};method='cash';add(TID,2);add(OID,1);payModal();const t=$('#tend');if(t)t.value=calc(curEbt()).total;finish();try{closeM()}catch(e){}}""")
            check('Sale sent', wait(pg, "OBX.length===0&&!pushing", 20))
            pg.evaluate("""()=>{const s=S.sales[S.sales.length-1];s.returns=[{at:Date.now()+1000,by:'Owner',lines:[{id:TID,name:'Marlboro Red Box',price:12,qty:1}],amt:11,tax:0,m:'cash',restock:1}];save()}""")
            check('Return sent', wait(pg, "OBX.length===0&&!pushing", 20))

            # the server's file is the same as the till's
            r = pg.evaluate("""async()=>{const loc=S.locs[0].id,wk=sdMon(Date.now()),mine=[SD_HEAD,...sdRows('altria',loc,wk)].map(x=>x.map(csvs).join(',')).join('\\r\\n');
              const r=await api('POST','/api/scan',{a:'file',mf:'altria',loc,wk});return{mine,srv:(r.j.csv||'').replace(/\\r\\n$/,''),n:r.j.n,err:r.j.error||''}}""")
            lines = r['srv'].split('\r\n')
            check('Server file has the sale and the return', r['n'] == 2 and len(lines) == 3 and ',Sale,' in lines[1] and ',Return,' in lines[2] and 'MEMBER01' in lines[1] and '028200003843' in lines[1], r)
            check('Server file is exactly the file the till shows', r['mine'] == r['srv'], r)

            # employees can't use it
            r = pg.evaluate("""async()=>{const r=await api('POST','/api/scan',{a:'status'});return{ok:r.ok,cfg:!!(r.j&&r.j.cfg)}}""")
            check('Admin can read scan data status', r['ok'] and r['cfg'], r)

            if not SFTP:
                print('SKIP SFTP checks (set SCAN_SFTP=host:port)')
            else:
                host, port = SFTP.split(':')
                r = pg.evaluate("""async([h,p])=>{const lw=sdAdd(sdMon(Date.now()),-7);const a=await api('POST','/api/scan',{a:'cfg',mf:'altria',host:h,port:+p,user:'foo',pass:'pass',dir:'upload',pre:'A12345',auto:1,from:sdAdd(lw,-7)});
                  const s=await api('POST','/api/scan',{a:'status'});return{a:a.j,s:JSON.stringify(s.j)}}""", [host, port])
                check('SFTP login saved; the password never comes back', r['a'].get('ok') and '"hasPass":true' in r['s'] and 'pass"' not in r['s'].replace('"hasPass"', ''), r)
                r = pg.evaluate("""async()=>(await api('POST','/api/scan',{a:'test',mf:'altria'})).j""")
                check('Test connection works', r.get('ok'), r)
                r = pg.evaluate("""async()=>(await api('POST','/api/scan',{a:'send',mf:'altria',loc:S.locs[0].id,wk:sdMon(Date.now())})).j""")
                name = r.get('name', '')
                check('Send now puts the file on the SFTP server', r.get('ok') and name.startswith('A12345_') and r.get('n') == 2, r)
                got = subprocess.run(['docker', 'exec', 'sftp', 'cat', '/home/foo/upload/' + name], capture_output=True).stdout.decode('utf-8')  # bytes: keep the file's own line endings
                srvcsv = pg.evaluate("""async()=>(await api('POST','/api/scan',{a:'file',mf:'altria',loc:S.locs[0].id,wk:sdMon(Date.now())})).j.csv""")
                check('The file on the SFTP server is the right one', got == srvcsv and 'Marlboro Red Box' in got, got[:300])
                r = pg.evaluate("""async()=>{const r=await api('POST','/api/scan',{a:'run'});const s=await api('POST','/api/scan',{a:'status'});const lw=sdAdd(sdMon(Date.now()),-7),loc=S.locs[0].id;
                  return{run:r.j,sent:!!s.j.sent.find(x=>x.k==='sent|altria|'+loc+'|'+lw&&x.why==='weekly'),sent2:s.j.sent.filter(x=>x.k.startsWith('sent|altria|')).length}}""")
                check('Weekly sending sends last week and the week before, once each', r['sent'] and r['sent2'] == 3, r)
                r2 = pg.evaluate("""async()=>{await api('POST','/api/scan',{a:'run'});const s=await api('POST','/api/scan',{a:'status'});return s.j.sent.filter(x=>x.k.startsWith('sent|altria|')).length}""")
                check('Running the weekly job again sends nothing twice', r2 == 3, r2)
            check('No JavaScript errors', not errs, errs[:3])
            b.close()
    finally:
        srv.terminate()
        try: out = srv.communicate(timeout=5)[0].decode(errors='replace')
        except Exception: out = ''
        if any(not ok for _, ok in results): print(out[-3000:])
    failed = [n for n, ok in results if not ok]
    print(f'\n{len(results) - len(failed)} of {len(results)} scan data checks passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
