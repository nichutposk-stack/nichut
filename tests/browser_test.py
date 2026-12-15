"""Bill Bex automatic checks in a real browser.

Opens the real Bill Bex page (index.html) in local mode with demo data and checks the things that must
never break: every screen opens without errors, totals and tax, deals, member prices, loyalty points,
stock, refunds, reports, end of day, barcode matching and purchase orders.

Run:  python tests/browser_test.py        (needs:  pip install playwright && python -m playwright install chromium)
Exits with code 1 if any check fails.
"""
import http.server, os, socketserver, sys, threading, time
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = int(os.environ.get('TEST_PORT', '8799'))
results = []


def serve():
    class Q(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k): super().__init__(*a, directory=ROOT, **k)
        def log_message(self, *a): pass
    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer(('127.0.0.1', PORT), Q)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def check(name, ok, info=''):
    results.append((name, bool(ok), info))
    print(('PASS ' if ok else 'FAIL ') + name + ('' if ok else '  ->  ' + str(info)))


# JavaScript helpers loaded into the page once Bill Bex is running
HELPERS = r"""
window.T={
  // one test item with a known price, tax, stock and barcode
  item(price,extra){const p=S.products.find(x=>x.name==='Test item '+price)||(()=>{const id=Math.max(0,...S.products.map(x=>x.id))+1;const n={id,name:'Test item '+price,cat:'Tests',base:price,cost:price/2,bc:[],pk:[],L:{},tags:[]};S.products.push(n);return n})();
    S.locs.forEach(l=>{p.L[l.id]={...(p.L[l.id]||{}),price,stock:50}});p.base=price;if(!Object.getOwnPropertyDescriptor(p,'price')){Object.defineProperty(p,'stock',{configurable:true,enumerable:false,get(){return(this.L[CUR]||{}).stock||0},set(v){(this.L[CUR]=this.L[CUR]||{}).stock=v}});Object.defineProperty(p,'price',{configurable:true,enumerable:false,get(){const o=(this.L[CUR]||{}).price;return o==null?this.base:o},set(v){(this.L[CUR]=this.L[CUR]||{}).price=v}})}p.cost=price/2;delete p.mp;delete p.mps;delete p.tx;p.na=1;Object.assign(p,extra||{});return p}, // na:1 = ordinary item (no ID check),
  reset(){cart=[];cust=null;disc={type:'%',val:0};S.promos=[];S.taxRate=8;S.locs.forEach(l=>delete l.tax);S.loy={rate:1};method='cash';try{closeM()}catch(e){}render()},
  customer(){const k='5550001111';S.cust[k]={n:'Test Customer',ph:k,pts:0,spent:0,visits:0};return k},
  // ring up the cart for cash, paying the exact total, and return the new sale
  payCash(){const n0=S.sales.length;payModal();const c=calc(curEbt());const t=$('#tend');if(t)t.value=c.total;finish();try{closeM()}catch(e){}return S.sales.length>n0?S.sales[S.sales.length-1]:null},
  near:(a,b)=>Math.abs(a-b)<0.005
};
"""


def main():
    httpd = serve()
    errors = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={'width': 1280, 'height': 900})
        pg = ctx.new_page()
        pg.on('pageerror', lambda e: errors.append(str(e)))
        pg.on('dialog', lambda d: d.accept())
        pg.goto(f'http://127.0.0.1:{PORT}/index.html')
        pg.wait_for_selector('input', timeout=15000)
        ins = pg.query_selector_all('input')
        ins[0].fill('Owner'); ins[1].fill('246813'); ins[2].fill('246813')
        pg.click('text=Create admin account'); time.sleep(0.8)
        pg.evaluate('demo()'); time.sleep(0.6)
        pg.evaluate(HELPERS)
        check('Bill Bex starts with no errors', not errors, errors[:3])

        # 1. every screen and every Reports and Settings tab opens without a JavaScript error
        before = len(errors)
        bad = pg.evaluate("""()=>{const out=[];const V=['sell','inventory','reports','customers','orders','daily','insights','dashboard','time','settings'];
          for(const v of V){try{setView(v);render()}catch(e){out.push(v+': '+e.message)}}
          setView('reports');for(const t of ['over','items','cats','staff','time','pay','tax','cust','sup','stores','vol','sales','refs','disc','gift','stock','alerts']){try{RTAB=t;render()}catch(e){out.push('report '+t+': '+e.message)}}
          setView('settings');for(const [t] of SET_SECS){try{setTab(t)}catch(e){out.push('settings '+t+': '+e.message)}}
          try{pcOpen();closeM();rcvOpen();closeM();cntOpen();closeM();ordOpen();closeM()}catch(e){out.push('stock screens: '+e.message)}
          setView('sell');return out}""")
        time.sleep(0.3)
        check('Every screen, report tab and settings tab opens', not bad and len(errors) == before, bad or errors[before:before + 3])

        # 2. totals and sales tax
        r = pg.evaluate("""()=>{T.reset();const p=T.item(10);add(p.id,2);const c=calc();return c}""")
        check('2 x $10 with 8% tax = $21.60', r['sub'] == 20 and r['tax'] == 1.6 and r['total'] == 21.6, r)

        r = pg.evaluate("""()=>{T.reset();const p=T.item(10,{tx:1});add(p.id,3);const c=calc();return c}""")
        check('Tax-free item has no tax', r['tax'] == 0 and r['total'] == 30, r)

        r = pg.evaluate("""()=>{T.reset();S.locs.find(l=>l.id===CUR).tax=10;const p=T.item(10);add(p.id,1);return calc()}""")
        check("A store's own tax rate is used", r['tax'] == 1 and r['total'] == 11, r)

        r = pg.evaluate("""()=>{T.reset();const p=T.item(9,{na:0});add(p.id,1);const id=needId();const t=[];const o=window.toast;window.toast=m=>t.push(m);const n0=S.sales.length;payModal();finish();window.toast=o;try{closeM()}catch(e){}return{id,blocked:S.sales.length===n0,msg:t[0]||''}}""")
        check('Age-restricted item cannot be sold without checking ID', r['id'] and r['blocked'] and 'ID' in r['msg'], r)

        # 3. deals
        r = pg.evaluate("""()=>{T.reset();const p=T.item(25);S.promos=[{t:'nfor',cnt:2,p:30,at:'item',v:p.id,on:1}];add(p.id,2);return calc()}""")
        check('2 for $30 on a $25 item takes $20 off', r['d'] == 20 and r['total'] == 32.4, r)

        r = pg.evaluate("""()=>{T.reset();const p=T.item(5);S.promos=[{t:'bxgy',x:2,y:1,at:'item',v:p.id,on:1}];add(p.id,3);return calc()}""")
        check('Buy 2 get 1 free', r['d'] == 5 and r['sub'] == 15, r)

        r = pg.evaluate("""()=>{T.reset();const p=T.item(20);S.promos=[{t:'pct',pct:10,at:'item',v:p.id,on:1}];add(p.id,1);return calc()}""")
        check('10% off promotion', r['d'] == 2 and r['total'] == 19.44, r)

        r = pg.evaluate("""()=>{T.reset();const p=T.item(20);disc={type:'$',val:5};add(p.id,1);return calc()}""")
        check('$5 manual discount, tax on the discounted price', r['d'] == 5 and r['tax'] == 1.2 and r['total'] == 16.2, r)

        # 4. member prices
        r = pg.evaluate("""()=>{T.reset();const p=T.item(25,{mp:20});add(p.id,1);const a=calc();cust=T.customer();const b=calc();return{a,b}}""")
        check('Member price only for members', r['a']['sub'] - r['a']['d'] == 25 and r['b']['sub'] - r['b']['d'] == 20, r)

        # 5. a full cash sale: stock, points on the deal price before tax, change
        r = pg.evaluate("""()=>{T.reset();const p=T.item(25);const s0=stk(p,CUR);S.promos=[{t:'nfor',cnt:2,p:30,at:'item',v:p.id,on:1}];cust=T.customer();add(p.id,2);
            const s=T.payCash();return{ok:!!s,total:s&&s.total,pts:s&&s.ptsE,cpts:S.cust[cust||'5550001111'].pts,stock:stk(p,CUR),s0,no:s&&s.no,cash:s&&s.method}}""")
        check('Cash sale is saved', r['ok'] and r['cash'] == 'cash', r)
        check('Sale takes 2 off stock', r['stock'] == r['s0'] - 2, r)
        check('Points: 30 on a "2 for $30" sale, not on tax', r['pts'] == 30 and r['cpts'] == 30, r)

        # 6. refund puts stock and points back, and reports net to zero
        r = pg.evaluate("""()=>{const s=S.sales[S.sales.length-1];const p=S.products.find(x=>x.id===s.lines[0].id);const before=stk(p,CUR);
            doRefund(s);const [a0,a1]=[dms(dkey(Date.now())),dms(dkey(Date.now()))+864e5];const R=rpCalc(a0,a1);
            return{stock:stk(p,CUR),before,cpts:S.cust['5550001111'].pts,refunded:!!s.refunded}}""")
        check('Refund puts the stock back', r['refunded'] and r['stock'] == r['before'] + 2, r)
        check('Refund takes the points back', r['cpts'] == 0, r)

        # 7. reports and end of day agree with the sales
        r = pg.evaluate("""()=>{T.reset();S.sales=[];const p=T.item(10);add(p.id,3);T.payCash();add(p.id,1);T.payCash();
            const a0=dms(dkey(Date.now())),R=rpCalc(a0,a0+864e5),V=volCalc(a0,a0+864e5),D=dayStats0(dkey(Date.now()));
            return{net:R.net,tax:R.tax,orders:R.orders,units:(R.items[p.id]||{}).u,vol:Object.values(V[p.id].u).reduce((a,b)=>a+b,0),dayTotal:D.total,dayOrders:D.orders}}""")
        check('Reports: 2 sales, $40 net, $3.20 tax', r['orders'] == 2 and abs(r['net'] - 40) < .005 and abs(r['tax'] - 3.2) < .005, r)
        check('Items and Volume reports count 4 units', r['units'] == 4 and r['vol'] == 4, r)
        check('End of day total matches ($43.20)', abs(r['dayTotal'] - 43.2) < .005 and r['dayOrders'] == 2, r)

        # 8. barcodes: the same UPC written different ways finds the same item
        r = pg.evaluate("""()=>{const p=T.item(3);p.bc=['012345678905'];p.pk=[{c:'10012345678902',n:6}];const q=T.item(4);q.bc=['01234565'];
            const w=T.item(5);w.bc=['00000749'];const f=c=>((byBC(c)||{}).p||{}).id;return{a:f('012345678905')===p.id,b:f('0012345678905')===p.id,pack:(byBC('10012345678902')||{}).n,e:f('012345000065')===q.id,e2:f('000000000079')===w.id,none:byBC('999')===null}}""")
        check('Barcode found as 12 and 13 digits', r['a'] and r['b'], r)
        check('Pack barcode adds 6', r['pack'] == 6, r)
        check('UPC-E item found by its long UPC-A', r['e'] and r['e2'], r)
        check('Unknown barcode finds nothing', r['none'], r)

        # 9. purchase order: draft, add by barcode, send, receive -> stock and cost go up
        r = pg.evaluate("""()=>{T.reset();const p=T.item(3);p.bc=['012345678905'];const s0=stk(p,CUR);S.sup['Test Supplier']={};p.sup='Test Supplier';
            const no=poNo();S.pos.push({no,sup:'Test Supplier',lines:[],status:'draft',at:Date.now(),loc:CUR});setView('orders');poOpen(no);
            poFind(no,'0012345678905');poFind(no,'0012345678905');const o=poGet(no);const qty=o.lines[0].qty;o.status='sent';o.sentAt=Date.now();render();
            recvModal(no);$('#rq0').value=2;$('#rc0').value='1.25';recv(no);
            return{qty,stock:stk(p,CUR),s0,status:poGet(no).status,cost:p.cost}}""")
        check('PO: scanning twice adds 2', r['qty'] == 2, r)
        check('PO: receiving adds stock and updates cost', r['stock'] == r['s0'] + 2 and abs(r['cost'] - 1.25) < .0001 and r['status'] == 'received', r)

        # 10. employees: no admin-only actions without permission
        r = pg.evaluate("""()=>{const saved=me;me={n:'Emp Test',role:'emp'};const out={drawer:canDrawer(),disc:canDisc(),edit:canEd(),costs:seeCost(),settings:canSee('settings')};me=saved;return out}""")
        check('A new employee cannot open the drawer, discount, edit items, see costs or settings', not any(r.values()), r)

        # 11. tobacco scan data: off by default, weekly file lists each tobacco line with its deals
        r = pg.evaluate("""()=>{T.reset();const off=!SCN().on;S.scan={on:1,mf:{altria:1,rai:1,itg:0},loy:1,st:{}};
            const t=T.item(12,{mf:'altria',um:'pack'});t.bc=['028200003843'];const o=T.item(6);
            S.promos=[{t:'nfor',cnt:2,p:22,at:'item',v:t.id,on:1,mf:'altria'}];cust=T.customer();S.cust[cust].mc='MEMBER01';add(t.id,2);add(o.id,1);
            const s=T.payCash();const l=s.lines.find(x=>x.id===t.id);s.returns=[{at:Date.now()+1,lines:[{id:t.id,qty:1}]}];
            const rows=sdRows('altria',CUR,sdMon(Date.now())),H=SD_HEAD,g=(row,k)=>row[H.indexOf(k)];const a=rows[0]||[],b=rows[1]||[];
            const out={off,n:rows.length,mf:l.mf,qty:g(a,'Quantity'),ext:g(a,'Extended Price'),mp:g(a,'Multi-pack Flag'),mq:g(a,'Multi-pack Quantity'),mfd:g(a,'Manufacturer Discount'),fin:g(a,'Final Sales Price'),
              upc:g(a,'UPC'),loy:g(a,'Loyalty ID'),um:g(a,'Unit of Measure'),rq:g(b,'Quantity'),rfin:g(b,'Final Sales Price'),rtype:g(b,'Transaction Type'),other:sdRows('rai',CUR,sdMon(Date.now())).length};
            let err='';try{setView('reports');RTAB='scan';render();out.tab=!!document.querySelector('#rpbody .kpi');sdModal();sdTag();closeM()}catch(e){err=e.message}out.err=err;
            S.scan={on:0};render();out.gone=!document.querySelector('.rptabs button[onclick*="scan"]');setView('sell');return out}""")
        check('Scan data is off until an admin turns it on', r['off'] and r['gone'], r)
        check('Scan data file: 2 for $22 manufacturer deal, member number, UPC', r['n'] == 2 and r['mf'] == 'altria' and r['qty'] == 2 and r['ext'] == '24.00' and r['mp'] == 'Y' and r['mq'] == 2
              and r['mfd'] == '2.00' and r['fin'] == '22.00' and r['upc'] == '028200003843' and r['loy'] == 'MEMBER01' and r['um'] == 'Pack' and r['other'] == 0, r)
        check('Scan data file: a return shows as minus 1', r['rq'] == -1 and r['rfin'] == '-11.00' and r['rtype'] == 'Return', r)
        check('Scan data report and settings open', r['tab'] and not r['err'], r)

        check('No JavaScript errors during the checks', not errors, errors[:5])
        b.close()
    httpd.shutdown()
    failed = [n for n, ok, _ in results if not ok]
    print(f'\n{len(results) - len(failed)} of {len(results)} checks passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
