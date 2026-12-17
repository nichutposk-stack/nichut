"""Offline selling, end to end, against the real Bill Bex server and a real Postgres database.

Sets up a new owner, rings up a sale online, cuts the internet, rings up more sales, reloads Bill Bex with no
internet, signs out and back in with a PIN while offline, then turns the internet back on and checks on the
server that every sale arrived exactly once and stock went down by exactly what was sold. Also checks that a
save sent twice is only applied once.

Run:  DATABASE_URL=postgres://... python tests/offline_test.py   (after npm install; needs Playwright + Chromium)
"""
import json, os, subprocess, sys, time, urllib.request
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = os.environ.get('OFFLINE_TEST_PORT', '3998')
BASE = f'http://127.0.0.1:{PORT}'
results = []


def check(name, ok, info=''):
    results.append((name, bool(ok)))
    print(('PASS ' if ok else 'FAIL ') + name + ('' if ok else '  ->  ' + str(info)))


def wait(pg, js, secs=20, every=0.25):
    end = time.time() + secs
    while time.time() < end:
        try:
            if pg.evaluate(js):
                return True
        except Exception:
            pass
        time.sleep(every)
    return False


def main():
    if not os.environ.get('DATABASE_URL'):
        print('FAIL DATABASE_URL is not set'); sys.exit(1)
    env = {**os.environ, 'PORT': PORT, 'PGSSL': 'off'}
    srv = subprocess.Popen(['node', os.path.join(ROOT, 'server.js')], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(60):
            try:
                if urllib.request.urlopen(BASE + '/healthz', timeout=2).status == 200: break
            except Exception:
                time.sleep(0.5)
        with sync_playwright() as p:
            b = p.chromium.launch()
            ctx = b.new_context(viewport={'width': 1280, 'height': 900})
            pg = ctx.new_page()
            errs = []
            pg.on('pageerror', lambda e: errs.append(str(e)))
            pg.on('dialog', lambda d: d.accept())
            pg.goto(BASE + '/pos')
            # new owner (server mode)
            pg.wait_for_selector('#sn0', timeout=30000)
            pg.fill('#sn0', 'Owner'); pg.fill('#sp0', '246813'); pg.fill('#sp1', '246813')
            pg.click('text=Create admin account')
            ok = wait(pg, "srvOn()&&!!stok&&!!me", 30)
            check('Owner set up and signed in on the server', ok, pg.evaluate("({srvState,stok:!!stok,me})"))
            wait(pg, "navigator.serviceWorker&&navigator.serviceWorker.controller!==null||true", 5)
            pg.evaluate("navigator.serviceWorker&&navigator.serviceWorker.ready")
            time.sleep(1)
            # a test item with 50 in stock, saved to the server
            pg.evaluate("""()=>{const id=Math.max(0,...S.products.map(x=>x.id))+1;const p={id,name:'Offline test item',cat:'Tests',base:10,cost:5,bc:[],pk:[],L:{},tags:[],na:1};
              S.locs.forEach(l=>{p.L[l.id]={price:10,stock:50}});S.products.push(p);norm();save();window.TID=id}""")
            ok = wait(pg, "OBX.length===0&&!pushing", 20)
            check('New item saved to the server', ok, pg.evaluate("({obx:OBX.length,err:obxErr})"))
            tid = pg.evaluate('TID')
            sell = f"""()=>{{cart=[];cust=null;disc={{type:'%',val:0}};method='cash';add({tid},1);payModal();const t=$('#tend');if(t)t.value=calc(curEbt()).total;finish();try{{closeM()}}catch(e){{}}return S.sales[S.sales.length-1].id}}"""
            s1 = pg.evaluate(sell)
            ok = wait(pg, "OBX.length===0&&!pushing", 20)
            check('Sale 1 (online) sent', ok)

            # internet off
            ctx.set_offline(True)
            s2 = pg.evaluate(sell)
            time.sleep(1.5)
            r = pg.evaluate("({obx:OBX.length,n:obxSales(),net:NET,bar:(document.getElementById('netbar')||{}).textContent||''})")
            check('Sale 2 (offline) is kept on the waiting list', r['obx'] >= 1 and r['n'] >= 1, r)
            check('The offline bar shows', 'No internet' in r['bar'], r)

            # reload with no internet: Bill Bex opens from the till's copy, keeps the waiting sale
            pg.reload()
            ok = wait(pg, "typeof S!=='undefined'&&srvState==='on'", 20)
            r = pg.evaluate(f"({{state:srvState,net:NET,obx:OBX.length,has2:S.sales.some(s=>s.id==='{s2}'),me:me&&me.n}})") if ok else {}
            check('Bill Bex opens with no internet (not "this device only")', ok and r.get('state') == 'on' and r.get('net') is False, r)
            check('Sale 2 is still there after the reload', r.get('has2') and r.get('obx', 0) >= 1, r)
            s3 = pg.evaluate(sell)
            check('Sale 3 can be rung up after the reload, offline', bool(s3))

            # sign out and back in with the PIN while offline
            pg.evaluate("lockNow()"); time.sleep(0.8)
            ok = wait(pg, "!me", 5)
            pg.evaluate("lk.pin='246813';lkGo()"); time.sleep(2)
            r = pg.evaluate("({me:me&&me.n,net:NET,obx:OBX.length})")
            if r['me'] != 'Owner': r['lock'] = pg.evaluate("($('#lock')||{}).innerText||''")[:300]; r['msg'] = pg.evaluate("lk.msg")
            check('PIN sign-in works with no internet', r['me'] == 'Owner' and r['net'] is False, r)
            s4 = pg.evaluate(sell)

            # internet back: everything sends by itself
            ctx.set_offline(False)
            pg.evaluate("dispatchEvent(new Event('online'))")
            ok = wait(pg, "NET&&OBX.length===0&&!pushing&&!!stok", 40)
            check('Internet back: the waiting sales send by themselves', ok, pg.evaluate("({net:NET,obx:OBX.length,err:obxErr,stok:!!stok})"))
            check('The offline bar goes away', wait(pg, "!document.getElementById('netbar')", 10))

            # what the server has
            pg.evaluate(f"window.TID={tid}")
            srvd = pg.evaluate("""async()=>{const r=await api('GET','/api/docs?since=0');const D={};r.j.docs.forEach(d=>D[d.id]=d.data);
              const sales=[];for(const id in D)if(id.startsWith('pos_S_'))Object.values(D[id].sales||{}).forEach(s=>sales.push(s.id));
              const L=D['pos_L_'+S.locs[0].id]||{};return{sales,stock:(L.stock||{})[TID]}}""")
            ids = [s1, s2, s3, s4]
            check('All 4 sales are on the server, each once', all(srvd['sales'].count(i) == 1 for i in ids), srvd)
            check('Stock went down by exactly 4 (50 -> 46)', srvd['stock'] == 46, srvd)

            # the same save sent twice counts once
            r = pg.evaluate(f"""async()=>{{const op=[{{id:'pos_L_'+S.locs[0].id,inc:{{stock:{{[TID]:-1}}}}}}],bid='dup-check-'+Date.now();
              const a=await api('POST','/api/push',{{ops:op,bid}}),b=await api('POST','/api/push',{{ops:op,bid}});
              const r=await api('GET','/api/docs?since=0');const L=r.j.docs.find(d=>d.id==='pos_L_'+S.locs[0].id).data;return{{a:a.j,b:b.j,stock:L.stock[TID]}}}}""")
            check('A save sent twice is applied once', r['stock'] == 45 and r['b'].get('dup') is True, r)
            check('No JavaScript errors', not errs, errs[:3])
            b.close()
    except Exception:
        srv.kill(); print('\n--- server log ---\n' + (srv.stdout.read().decode(errors='replace') if srv.stdout else '')[-4000:]); raise
    finally:
        srv.kill()
        out = srv.stdout.read().decode(errors='replace') if srv.stdout else ''
    failed = [n for n, ok in results if not ok]
    if failed:
        print('\n--- server log ---\n' + out[-3000:])
    print(f'\n{len(results) - len(failed)} of {len(results)} offline checks passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
