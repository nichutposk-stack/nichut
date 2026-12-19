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
        r = pg.evaluate("""()=>{T.reset();const p=T.item(30),m0=S.loy&&S.loy.mp;S.promos=[{t:'pct',pct:10,at:'item',v:p.id,on:1,mo:1}];S.loy={...(S.loy||{}),mp:{...(m0||{}),po:1}};cust=null;add(p.id,1);const a=calc().d;cust=T.customer();const b=calc().d;
            S.loy.mp={...S.loy.mp,po:0};const c=calc().d;S.loy.mp=m0;S.promos=[];cart=[];cust=null;return{a,b,c}}""")
        check('Members-only promotion: members get it, others don\'t, and it stops when the admin turns it off', r['a'] == 0 and abs(r['b'] - 3) < .01 and r['c'] == 0, r)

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

        # 12. lottery: receive a pack by barcode, activate, count, sold out, rung up, payout, report
        r = pg.evaluate("""async()=>{T.reset();const W=ms=>new Promise(r=>setTimeout(r,ms));S.lot={on:1,comm:5,ocomm:5,dir:'up',gd:4,pd:6,bins:{[CUR]:10},games:{'123':{n:'Lucky 7s',p:5,sz:30}},books:{}};
            LLOC=CUR;lotPacks();lotRecvScan('0123004567');const ids=Object.keys(LOT().books),id=ids[0],b0=LOT().books[id];
            lotAct(id);$('#labin').value='1';$('#las0').value='0';lotActGo(id,0);const st=LOT().books[id].st;
            LCN=null;lotCountV();lotScanTo('0123004567012');const scanned=LCN.t[id];LCN.t[id]='7';lotSave();await W(5);
            const c1=Object.values(LOTC()).sort((a,b)=>a.at-b.at)[0],s1=lotCountSold(c1);
            lotBook(id,{st:'out',out:Date.now()});await W(5);LCN=null;lotCountV();lotSave();const c2=Object.values(LOTC()).sort((a,b)=>b.at-a.at)[0],s2=lotCountSold(c2);
            lotItems();const it=S.products.find(p=>p.name==='Scratch $5');it.na=1;cust=T.customer();add(it.id,7);const sale=T.payCash();
            const d=DY()[dkey(Date.now())]=DY()[dkey(Date.now())]||{};(d.cio=d.cio||[]).push({at:Date.now(),by:'Owner',t:'out',a:20,r:'Lottery payout'});
            const D=lotDays(CUR,dkey(Date.now()),dkey(Date.now()))[0];let err='';try{LTAB='report';lotReport();LTAB='set';lotSet();closeM()}catch(e){err=e.message}
            return{n:ids.length,g:b0.g,pk:b0.pk,st,scanned,s1,s2,sc:D.sc,rs:D.rs,po:D.po,tax:sale.tax,pts:sale.ptsE||0,err}}""")
        check('Lottery: a pack is received from its barcode and activated', r['n'] == 1 and r['g'] == '123' and r['pk'] == '4567' and r['st'] == 'act', r)
        check('Lottery: scanning a ticket reads its number', r['scanned'] == '12', r)
        check('Lottery: count of ticket 7 = 7 sold, $35; sold out counts the other 23', r['s1'] == {'n': 7, 'amt': 35} and r['s2'] == {'n': 23, 'amt': 115}, r)
        check('Lottery report: $150 by count, $35 rung up, $20 payout', r['sc'] == 150 and r['rs'] == 35 and r['po'] == 20 and not r['err'], r)
        check('Lottery items have no tax and earn no points', r['tax'] == 0 and r['pts'] == 0, r)

        # 13. moving from another POS: a Square-style item file, an Excel file, gift cards
        r = pg.evaluate("""()=>{T.reset();const rows=[['Token','Item Name','Variation Name','SKU','Category','Price','Current Quantity Main','GTIN','Default Unit Cost'],
              ['a','Latte','Small','LAT-S','Coffee','4.50','','','1.10'],['b','Latte','Large','LAT-L','Coffee','5.25','','','1.40'],['c','Granola Bar','Regular','','Snacks','2.00','24','12345678905','0.80']];
            invTake(rows,'square.csv');const m={...IMM.map};invPlan(invRemap(),'square.csv');const plan=IMP.plan.length;invApply();
            const s=S.products.find(p=>p.name==='Latte Small'),g=S.products.find(p=>p.name==='Granola Bar');
            return{m,plan,s:s&&{vg:s.vg,vn:s.vn,base:s.base,cost:s.cost,cat:s.cat,bc:s.bc},g:g&&{bc:g.bc,stock:g.stock,base:g.base}}}""")
        check('Square item file: columns matched by themselves', r['m']['name'] == 1 and r['m']['vn'] == 2 and r['m']['price'] == 5 and r['m']['stock'] == 6 and r['m']['bc'] == 7 and r['m']['cost'] == 8 and r['m']['cat'] == 4, r)
        check('Square item file: sizes become a variant group, prices and costs come in', r['plan'] == 3 and r['s'] and r['s']['vg'] == 'Latte' and r['s']['vn'] == 'Small' and r['s']['base'] == 4.5 and r['s']['cost'] == 1.1 and r['s']['cat'] == 'Coffee' and r['s']['bc'] == ['LAT-S'], r)
        check('Square item file: barcode, stock and "Regular" handled', r['g'] and r['g']['bc'] == ['012345678905'] and r['g']['stock'] == 24 and r['g']['base'] == 2, r)
        import base64, io, zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('[Content_Types].xml', '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
            z.writestr('xl/workbook.xml', '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Items" sheetId="1" r:id="rId1"/></sheets></workbook>')
            z.writestr('xl/_rels/workbook.xml.rels', '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="x" Target="worksheets/items.xml"/></Relationships>')
            z.writestr('xl/sharedStrings.xml', '<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Name</t></si><si><t>Price</t></si><si><t>Barcode</t></si><si><t>Iced Tea</t></si></sst>')
            z.writestr('xl/worksheets/items.xml', '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="D1" t="s"><v>2</v></c></row><row r="2"><c r="A2" t="s"><v>3</v></c><c r="B2"><v>3.5</v></c><c r="D2"><v>28200003843</v></c></row></sheetData></worksheet>')
        b64 = base64.b64encode(buf.getvalue()).decode()
        r = pg.evaluate("""async(b)=>{const u=Uint8Array.from(atob(b),c=>c.charCodeAt(0));return await xlsxRows(u.buffer)}""", b64)
        check('Excel (.xlsx) file is read, with an empty column kept in place', r == [['Name', 'Price', '', 'Barcode'], ['Iced Tea', '3.5', '', '28200003843']], r)
        r = pg.evaluate("""()=>{GCI={rows:[['Card Number','Balance'],['GC 1001','25.00'],['GC-1002','$10'],['x','5']],head:['Card Number','Balance'],c:0,b:1,fname:'g.csv',kind:'gift'};const P=gcImpPlan();gcImpApply();return{n:P.out.length,bad:P.bad.length,a:S.gc['GC1001']&&S.gc['GC1001'].bal,b:S.gc['GC-1002']&&S.gc['GC-1002'].bal}}""")
        check('Gift card balances import', r['n'] == 2 and r['bad'] == 1 and r['a'] == 25 and r['b'] == 10, r)

        # 14. Today at a glance, and clock in by location (phone location is faked here)
        r = pg.evaluate("""async()=>{T.reset();const it=T.item(7);add(it.id,2);T.payCash();setView('today');const html=$('#app').innerHTML;
            const L=S.locs.find(l=>l.id===CUR);L.geo={lat:47.6,lng:-122.3,r:150,m:'block'};const fake=(lat,lng)=>{navigator.geolocation.getCurrentPosition=(ok)=>ok({coords:{latitude:lat,longitude:lng,accuracy:10}})};
            Object.keys(TC()).forEach(k=>{if(TC()[k].by===me.n)delete TC()[k]});const before=Object.keys(TC()).length;
            fake(47.62,-122.3);await clockInGeo();await new Promise(r=>setTimeout(r,50));const far=Object.keys(TC()).length-before;closeM();
            fake(47.6005,-122.3);await clockInGeo();await new Promise(r=>setTimeout(r,50));const sh=Object.values(TC()).find(s=>s.by===me.n&&!s.out);
            delete L.geo;setView('sell');return{today:/Sales so far/.test(html)&&/[$]14[.]00/.test(html),far,near:sh&&sh.g,d:Math.round(geoDist({lat:47.6,lng:-122.3},{lat:47.62,lng:-122.3}))}}""")
        check('Today shows the sales so far', r['today'], r)
        check('Clock in by location: 2 km away is refused, 55 m away clocks in', r['far'] == 0 and r['near'] and r['near']['ok'] == 1 and r['near']['d'] < 100 and 2200 < r['d'] < 2250, r)

        # 15. customer accounts (buy now, pay later), staff tasks, quick photo add
        r = pg.evaluate("""async()=>{T.reset();S.haOn=1;const it=T.item(15);const k=T.customer();S.cust[k].ha={on:1,lim:100};S.cust[k].hab=0;
            cust=k;add(it.id,2);payModal();haPay();const sp=splits.map(p=>({m:p.m,a:p.a}));finish();try{closeM()}catch(e){}const s=S.sales[S.sales.length-1];const owe1=S.cust[k].hab;
            RT={no:s.no,q:{0:1},m:'acct',rs:1};retSave(s,R2(s.total/2));try{closeM()}catch(e){}const owe2=S.cust[k].hab;
            haTake(k);$('#hpa').value='5';haTake2(k,'cash');const owe3=S.cust[k].hab,cio=((DY()[dkey(Date.now())]||{}).cio||[]).slice(-1)[0];
            cart=[];cust=k;add(it.id,9);payModal();haPay();const capped=splits.find(p=>p.m==='acct');splits=[];method='cash';try{closeM()}catch(e){}cart=[];cust='';
            const rows=haRows(k).length;haStmt(k);const st=/Account statement/.test($('#layer').innerText);closeM();
            return{sp,total:s.total,pays:s.pays,owe1,owe2,owe3,cio:cio&&cio.a,capped:capped&&capped.a,avail:R2(100-owe3),rows,st}}""")
        check('Account: the sale goes on the account and they owe the total', r['sp'] and r['sp'][0]['m'] == 'acct' and abs(r['owe1'] - r['total']) < .005 and r['pays'][0]['m'] == 'acct', r)
        check('Account: a return goes back on it, a cash payment comes off it and into the drawer', abs(r['owe2'] - (r['total'] - round(r['total']/2, 2))) < .01 and abs(r['owe3'] - (r['owe2'] - 5)) < .01 and r['cio'] == 5, r)
        check('Account: charging stops at the limit, and the statement lists it all', abs(r['capped'] - r['avail']) < .01 and r['rows'] == 3 and r['st'], r)
        r = pg.evaluate("""()=>{T.reset();S.tasks={};TKE={k:''};tkEdit('');$('#tke1').value='Restock the drinks fridge';$('#tke5').value='day';$('#tke8').checked=true;tkEditSave();closeM();
            const k=Object.keys(TK())[0],n0=tkCount();tkDo(k);tkSave();closeM();const w=tkWaiting().length,n1=tkCount();setView('today');const today=/Tasks/.test($('#app').innerText);
            tkAns(k,1);const st=tkNow(TK()[k]).st;setView('sell');return{n0,w,n1,today,st}}""")
        check('Tasks: a daily task shows, is done, waits for a manager and is approved', r['n0'] == 1 and r['w'] == 1 and r['n1'] == 0 and r['today'] and r['st'] == 'ok', r)
        r = pg.evaluate("""async()=>{const c=document.createElement('canvas');c.width=1600;c.height=1200;const x=c.getContext('2d');x.fillStyle='#c33';x.fillRect(0,0,1600,1200);
            const b=await new Promise(ok=>c.toBlob(ok,'image/png'));const d=await shrinkImg(b,1100,.84);const i=new Image();await new Promise(ok=>{i.onload=ok;i.src=d});S.qpOn=0;const off=qpUse();S.qpOn=1;qpaOpen();const ok=/Quick photo add/.test($('#layer').innerText);closeM();S.qpOn=0;return{jpeg:d.startsWith('data:image/jpeg'),w:i.width,ok,off}}""")
        check('Quick photo add is off until an admin turns it on; then it opens and shrinks the photo', r['off'] is False and r['jpeg'] and r['w'] == 1100 and r['ok'], r)

        # 16. sold by weight, safe drops, importing past sales, stock value
        r = pg.evaluate("""()=>{T.reset();const it=T.item(2.75);it.wt='lb';it.nt=1;const off={wt:!S.wtOn,drop:!S.dropOn,val:!S.valOn,past:!S.pastOn,shop:!S.shopOn};add(it.id);const byPiece=cart.length===1&&!cart[0].w;cart=[];delete it.wt;
            const more=(moreMenu.toString().includes('dropOn'));S.wtOn=S.dropOn=S.valOn=S.pastOn=1;return{off,byPiece,more}}""")
        check('Sold by weight, safe drops, stock value, past sales and Shopify are off until an admin turns them on', all(r['off'].values()) and r['byPiece'], r)
        r = pg.evaluate("""()=>{T.reset();const it=T.item(2.5);it.na=1;it.wt='lb';it.nt=1;const st0=it.stock;add(it.id);$('#wtw').value='1.5';wtAdd();const l1={...cart[0]};
            add(it.id);$('#wtw').value='0.5';wtAdd();const l2={...cart[0]};const s=T.payCash();return{p1:l1.price,w1:l1.w,p2:l2.price,w2:l2.w,n:l2.name,lines:cart.length,total:s&&s.sub,stock:it.stock===st0}}""")
        check('Sold by weight: 1.5 lb at $2.50 = $3.75, another 0.5 lb makes 2 lb = $5.00', r['p1'] == 3.75 and r['w1'] == 1.5 and r['p2'] == 5 and r['w2'] == 2 and '2 lb' in r['n'] and r['total'] == 5 and r['stock'], r)
        r = pg.evaluate("""()=>{T.reset();const it=T.item(50);add(it.id,4);T.payCash();const before=drawerNow();S.locs.find(l=>l.id===CUR).dropAt=100;const due=dropDue();
            dropModal();$('#dra').value='150';$('#drb').value='A12';dropSave();const d=DY()[dkey(Date.now())];const after=drawerNow();const due2=dropDue();delete S.locs.find(l=>l.id===CUR).dropAt;
            return{before,after,due,due2,drop:d.drops&&d.drops[0],cio:(d.cio||[]).slice(-1)[0]}}""")
        check('Safe drop: $150 comes out of the expected drawer cash, with its bag number', r['due'] and r['after'] == round(r['before'] - 150, 2) and r['drop'] and r['drop']['bag'] == 'A12' and r['cio']['r'].startswith('Safe drop'), r)
        r = pg.evaluate("""()=>{T.reset();const it=T.item(3);it.bc=['111222333444'];const st0=it.stock,n0=S.sales.length;
            const rows=[['Date','Receipt','Item','SKU','Qty','Price','Payment'],['03/05/2025 2:15 PM','R100','Whatever name','111222333444','2','3.00','Cash'],['03/05/2025 2:15 PM','R100','Old item not in Bill Bex','','1','4.50','Cash'],['2025-03-06 09:00','R101','Coffee','','1','2.25','Visa'],['bad','R102','x','','1','1','Cash']];
            PSI={rows,head:rows[0],map:{},fname:'past.csv',loc:CUR};const head=rows[0].map(h=>h.toLowerCase());PS_F.forEach(([k,,,n])=>{PSI.map[k]=head.findIndex(h=>n.includes(h))});
            const P=pastPlan();pastApply();const imp=S.sales.filter(s=>s.imp);PSI={rows,head:rows[0],map:{...PSI&&PSI.map||{}},fname:'past.csv',loc:CUR};
            PSI.map={};PS_F.forEach(([k,,,n])=>{PSI.map[k]=head.findIndex(h=>n.includes(h))});const again=pastPlan();const a=imp.find(s=>s.ono==='R100');
            return{n:P.out.length,bad:P.bad.length,imp:imp.length,again:again.out.length,lines:a&&a.lines.length,matched:a&&a.lines[0].id===it.id,sub:a&&a.sub,day:a&&dkey(a.at),stock:it.stock===st0,pay:(imp.find(s=>s.ono==='R101')||{}).method}}""")
        check('Past sales: rows become sales by receipt, items matched by barcode, a bad row skipped', r['n'] == 2 and r['bad'] == 1 and r['imp'] == 2 and r['lines'] == 2 and r['matched'] and r['sub'] == 10.5 and r['day'] == '2025-03-05', r)
        check('Past sales: stock unchanged, card payments read, importing again adds nothing', r['stock'] and r['pay'] == 'card' and r['again'] == 0, r)
        r = pg.evaluate("""()=>{T.reset();S.products.forEach(p=>{p.L[CUR].stock=0});const a=T.item(5.17);a.cost=2;a.L[CUR].stock=10;const b=T.item(6.17);b.cost=3;b.L[CUR].stock=4;add(a.id,1);T.payCash();
            const html=rpValue(),t=document.createElement('div');t.innerHTML=html;const bs=[...t.querySelectorAll('.stat b')].map(x=>x.textContent);return{b:bs,m:[money(30),money(18),money(12)],sa:a.L[CUR].stock}}""")
        check('Stock value: total at cost, moving and not moving', r['b'][0] == r['m'][0] and r['b'][2] == r['m'][1] and r['b'][3] == r['m'][2], r)

        # 17. smart tasks on the till, the weekly summary, and the Promotions page
        r = pg.evaluate("""()=>{T.reset();const a=T.item(4.11),b=T.item(4.12),k=dkey(Date.now());S.tasks={};
            TK().c1={g:'cnt',n:'Count 2 items',loc:CUR,due:k,it:[a.id,b.id],who:'',log:{}};TK().c2={g:'rc',n:'Recount',loc:CUR,due:k,it:[a.id],not:me.n,log:{}};TK().c3={g:'fill',n:'Fill',loc:CUR,due:k,from:'23:59',log:{}};
            const mine={c1:tkMine(TK().c1),c2:tkMine(TK().c2),c3:!tkMine(TK().c3)||nowHM()>='23:59'};
            tkDo('c1');const inputs=document.querySelectorAll('[id^=tkc_]').length;$('#tkc_'+a.id).value='5';const blocked=tkData(TK().c1)===null;$('#tkc_'+b.id).value='0';const d=tkData(TK().c1);closeM();
            TK().o1={g:'open',n:'Opening checklist',loc:CUR,due:k,cl:['Lights','Coffee'],log:{}};S.at={on:1};atAfterIn();const opened=!!document.querySelector('#tkcl_1');const cl0=tkData(TK().o1);
            document.querySelectorAll('[id^=tkcl_]').forEach(e=>e.checked=true);const cl=tkData(TK().o1);closeM();
            TK().t1={g:'tmp',n:'Coolers',loc:CUR,due:k,cool:['Walk-in','Front'],log:{}};tkDo('t1');$('#tkt_0').value='38';$('#tkt_1').value='45';const tm=tkData(TK().t1);closeM();
            return{mine,inputs,blocked,d,opened,cl0:cl0===null,cl,tm,ids:[a.id,b.id]}}""")
        check('Smart tasks: a recount is hidden from the first counter; afternoon tasks wait until their time', r['mine']['c1'] and not r['mine']['c2'] and r['mine']['c3'], r['mine'])
        check('Stock count task: one box per item, every item must be counted', r['inputs'] == 2 and r['blocked'] and r['d'] == {'cnt': {str(r['ids'][0]): 5, str(r['ids'][1]): 0}}, r)
        check('Opening checklist opens after clocking in, and every line must be ticked', r['opened'] and r['cl0'] and r['cl'] == {'cl': 2}, r)
        check('Cooler task takes a temperature for each cooler', r['tm'] == {'tmp': [38, 45]}, r['tm'])
        r = pg.evaluate("""()=>{atModal();$('#at0').checked=true;$('#at1').checked=true;$('#at1n').value='12';$('#at3').checked=true;$('#at3o').value='One\\nTwo';$('#at7').checked=true;$('#at7c').value='Walk-in, Front';atSave();
            const a=JSON.parse(JSON.stringify(S.at));S.auto={wk:{'2026-11-30':{from:'2026-11-30',to:'2026-12-06',tasks:{done:9,all:10},cnt:{items:40,off:3},emp:{Sam:{sales:50,td:5,tl:1,co:2,ref:9,refA:90,disc:1,discA:2,ns:4}},flags:[{n:'Sam',f:'ref',label:'refunds and returns',v:9,per100:18,avg100:2}]}}};
            wkModal();const w=document.querySelector('#layer').innerText;closeM();view='today';render();const today=$('#app').innerText;S.at={};S.auto={};
            return{a,w:/90%/.test(w)&&/Sam/.test(w)&&/18 per 100 sales/.test(w),today:/Smart tasks/.test(today)&&/to look at/.test(today)}}""")
        check('Smart task settings save', r['a']['on'] == 1 and r['a']['cnt'] == {'on': 1, 'n': 12, 'per': 1} and r['a']['chk']['open'] == ['One', 'Two'] and r['a']['tmp']['cool'] == ['Walk-in', 'Front'], r['a'])
        check('Weekly summary shows tasks done and what to look at; Today shows the smart tasks card', r['w'] and r['today'], r)
        r = pg.evaluate("""()=>{setView('promotions');const t=[...document.querySelectorAll('.rptabs button')].map(b=>b.textContent);PTAB='reb';render();const reb=$('#app').innerText;PTAB='scan';render();const scan=$('#app').innerText;PTAB='pr';
            setView('reports');const rt=[...document.querySelectorAll('.rptabs button')].map(b=>b.textContent);setView('sell');return{t,reb:/Manage rebates/.test(reb),scan:/Scan data settings/.test(scan),rt}}""")
        check('Promotions page has promotions, rebates and scan data; Reports no longer has them', r['t'][:3] == ['Promotions', 'Rebates', 'Scan data'] and r['reb'] and r['scan'] and 'Rebates' not in r['rt'] and 'Scan data' not in r['rt'], r)

        # 18. settings sections, named and grouped the way other POS systems do
        r = pg.evaluate("""()=>{setView('settings');const out={};for(const [k,t] of SET_SECS.filter(([k])=>k!=='account'||srvOn())){setTab(k);out[t]=[...document.querySelectorAll('.setbody .setcard b, .setbody h3, .setbody .srh b')].map(e=>e.textContent.trim())}setTab('staff');setView('sell');return out}""")
        want = {'Checkout & Payments': ['Payment buttons', 'Tips', 'Customer accounts (pay later)', 'Safe drops'], 'Hardware & Receipts': ['Card machine', 'Receipt printer and cash drawer', 'Receipt design', 'Customer display and slides'],
                'Items & Inventory': ['Sold by weight', 'Stock value report', 'Categories'], 'Tasks & Alerts': ['Smart tasks'], 'Data & Imports': ['Moving from another POS', 'Import past sales'], 'Sales Channels & Labels': ['Online selling', 'Shopify']}
        miss = {k: [x for x in v if x not in r.get(k, [])] for k, v in want.items()}
        check('Settings: sections named like other POS systems, each card in its section', list(r)[:5] == ['Team & Permissions', 'Locations & Devices', 'Items & Inventory', 'Checkout & Payments', 'Hardware & Receipts'] and not any(miss.values()) and 'Smart tasks' not in r['Checkout & Payments'], [list(r), miss])
        for t in ['items', 'sales', 'hw', 'account']:
            pg.evaluate("t=>{setView('settings');setTab(t)}", t); time.sleep(.4); pg.screenshot(path=f'/tmp/set_{t}.png', full_page=True)
        r = pg.evaluate("""()=>{setView('settings');setTab('staff');const s0=SEC;SEC={events:[{at:Date.now(),kind:'login',name:'Boss',ip:'1.2.3.4'},{at:Date.now(),kind:'fail',name:'Sam',ip:'1.2.3.5'}],sessions:[],acct:{on:1,email:'owner@example.com',backupLeft:2,mail:1}};
            document.querySelector('.setbody').innerHTML='<h3 class="settitle">Account & Security</h3>'+setSecV();const t=document.querySelector('.setbody').innerText;SEC=s0;return{raw:t.slice(0,300),t:/Sign-in/.test(t)&&/owner@example.com/.test(t)&&/Wrong PIN or password/.test(t)&&/2 backup codes left/.test(t)&&/Failed or blocked, 7 days/.test(t)}}""")
        pg.screenshot(path='/tmp/set_account.png', full_page=True)
        check('Account & Security page: plan, sign-in, sign out others, activity', r['t'], r)
        pg.set_viewport_size({'width': 390, 'height': 844}); pg.evaluate("()=>{setTab('sales')}"); time.sleep(.3); pg.screenshot(path='/tmp/set_phone.png', full_page=True); pg.set_viewport_size({'width': 1280, 'height': 900})
        pg.evaluate("()=>{setTab('staff');setView('sell')}")

        # 19. Dashboard in sections
        r = pg.evaluate("""()=>{const o={};for(const t of ['over','week','cash','stock']){DTAB=t;setView('dashboard');o[t]=$('#app').innerText}DTAB='over';setView('sell');return o}""")
        check('Dashboard: Overview, Week, Cash and Stock tabs each show their part', 'Sales through the day' in r['over'] and 'Week overview' in r['week'] and 'Shift over / short' in r['cash'] and 'POS cash balance' in r['cash'] and 'POS cash balance' not in r['over'] and 'Week overview' not in r['over'], {k: v[:120] for k, v in r.items()})

        # 20. colour themes: one for the back office, one for the Register; orange stays the default
        r = pg.evaluate("""()=>{S.thm={};setView('dashboard');const d0=document.body.dataset.acc||'orange';thmSet('bo','purple');thmSet('reg','green');setView('dashboard');const bo=document.body.dataset.acc,acc=getComputedStyle(document.body).getPropertyValue('--acc').trim();
            setView('sell');const reg=document.body.dataset.acc,g3=getComputedStyle(document.body).getPropertyValue('--g3').trim();S.thm={bo:'nope'};setView('settings');const bad=document.body.dataset.acc||'orange';S.thm={};setView('sell');return{d0,bo,acc,reg,g3,bad,n:THEMES.length}}""")
        check('Colour themes: 5 choices, back office and Register each keep their own, orange by default', r['d0'] == 'orange' and r['bo'] == 'purple' and r['acc'] == '#6d3fd6' and r['reg'] == 'green' and r['g3'] == '#1a9c57' and r['bad'] == 'orange' and r['n'] == 5, r)

        # 21. cloud card machines (Dejavoo / Clover) from any device: a sale, a lost answer and Try again, settings
        r = pg.evaluate("""async()=>{T.reset();const s0=srvState,a0=window.api,calls=[];srvState='on';const ans=[{ok:1,j:{approved:false,lost:true,ref:'X'}},{ok:1,j:{approved:true,again:1,approvedCents:1080,last4:'4242',cardType:'Visa',auth:'OK1',txn:'77',kind:'dejavoo'}}];
            window.api=async(m,u,b)=>{if(u==='/api/term'&&b.a==='pay'){calls.push(b);const x=ans.shift();if(x.j.lost)x.j.ref=b.ref;return x}return a0(m,u,b)};
            TERM={k:'dejavoo',tid:'t1'};const on=paxOn();const p=T.item(10);add(p.id,1);method='card';const n0=S.sales.length;payModal();finish();await new Promise(r=>setTimeout(r,150));
            const lost=($('#layer').innerText||'').includes('did not answer');tRetry();await new Promise(r=>setTimeout(r,150));try{closeM()}catch(e){}
            const s=S.sales.length>n0?S.sales[S.sales.length-1]:null;window.api=a0;srvState=s0;TERM={k:'',tid:''};
            return{on,lost,n:calls.length,prev:calls[1]&&calls[1].prev===calls[0].ref,diffRef:calls[1]&&calls[1].ref!==calls[0].ref,saved:!!s,card:s&&(s.card||((s.pays||[]).find(x=>x.card)||{}).card),method:s&&s.method}}""")
        check('Cloud card machine: a sale goes to Bill Bex, which talks to Dejavoo or Clover', r['on'] and r['n'] == 2 and r['saved'] and r['method'] == 'card', r)
        check('Cloud card machine: a lost answer shows Try again, and Try again asks about the lost try first', r['lost'] and r['prev'] and r['diffRef'], r)
        check('Cloud card machine: the card is recorded once with last 4 and approval', bool(r['card']) and r['card'].get('l4') == '4242' and r['card'].get('auth') == 'OK1' and r['card'].get('tk') == 'dejavoo', r['card'])
        r = pg.evaluate("""()=>{const ua=Object.getOwnPropertyDescriptor(Navigator.prototype,'userAgent');Object.defineProperty(navigator,'userAgent',{value:'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)',configurable:true});
            TML=[];TERM={k:'',tid:''};termModal();const t=$('#layer').innerText;TERM={k:'manual',brand:''};termModal();const m=$('#layer').innerText;const kd=termKind(),on=paxOn();closeM();TERM={k:'',tid:''};delete navigator.userAgent;
            return{mac:/not a Windows computer/.test(t)&&/Dejavoo/.test(t)&&/Clover/.test(t)&&/Verifone, Ingenico/.test(t),manual:/key the amount into the card machine/.test(m),kd,on}}""")
        check('Card machine settings: on a Mac, Dejavoo and Clover are offered and PAX is marked as Windows-only', r['mac'], r)
        check('Verifone, Ingenico and others: used on their own, the cashier keys the amount in', r['manual'] and r['kd'] == 'manual' and not r['on'], r)
        # 22. item page: supplier, how it comes (single or carton), cost of one and carton cost all in one section
        r = pg.evaluate("""()=>{T.reset();setView('inventory');const p=T.item(5);p.cost=4;p.sup='';prodModal(p.id);const sec=[...document.querySelectorAll('#layer .istep')].find(x=>/Supplier and cost/.test(x.querySelector('h3').textContent));
            const inSec=['psup','pbun','pbuq','pcst','pbuc'].every(i=>sec&&sec.querySelector('#'+i));$('#pbun').value='Carton';$('#pbuq').value='10';buSync(0);const ctn=$('#pbuc').value,show=$('#pbuw').style.display;closeM();return{inSec,ctn,show}}""")
        check('Item page: supplier, carton or single, cost of one and carton cost are together in one section', r['inSec'] and r['ctn'] == '40.00' and r['show'] == 'block', r)
        r = pg.evaluate("""()=>{T.reset();setView('inventory');const p=T.item(5);prodModal(p.id);const sec=[...document.querySelectorAll('#layer .istep')].find(x=>/Supplier and cost/.test(x.querySelector('h3').textContent));
            const r={vs:!!(sec&&sec.querySelector('#vsrows')),dc:!!(sec&&sec.querySelector('#pdcn')),pk:!!(sec&&sec.querySelector('#pkrows')),old:!document.querySelector('#layer details[data-k="buy"]')};closeM();return r}""")
        check('Item page: other suppliers, Discontinued and pack/carton barcodes are in the Supplier and cost section too', r['vs'] and r['dc'] and r['pk'] and r['old'], r)

        # 23. reorder levels from sales: Bill Bex sets and updates its own levels, never the ones typed by hand
        r = pg.evaluate("""()=>{T.reset();const a=T.item(3.25),b=T.item(3.75),L=CUR,s0=S.sales;S.ars={on:0,auto:1,rd:7,ud:14};
            a.L[L].rp=99;delete a.L[L].ra;delete b.L[L].rp;delete b.L[L].ra;const t=Date.now()-864e5;
            S.sales=[...s0,...[...Array(28)].map((_,i)=>({at:t-i*36e5,loc:L,lines:[{id:a.id,qty:2},{id:b.id,qty:2}]}))];
            arsCalc();const b1={rp:b.L[L].rp,up:b.L[L].up,ra:b.L[L].ra},a1=a.L[L].rp;
            S.sales=[...s0,...[...Array(56)].map((_,i)=>({at:t-i*36e5,loc:L,lines:[{id:b.id,qty:2}]}))];arsCalc();const b2=b.L[L].rp;S.sales=s0;delete b.L[L].rp;delete b.L[L].up;delete b.L[L].ra;delete a.L[L].rp;S.ars={};return{b1,a1,b2}}""")
        check('Reorder levels from sales: 2 a day sets reorder at 14 and order up to 28, a level typed by hand stays', r['b1'] == {'rp': 14, 'up': 28, 'ra': 1} and r['a1'] == 99, r)
        check('Reorder levels from sales: when sales go up, Bill Bex updates the levels it set', r['b2'] == 28, r)

        # 24. carton barcode with a member price
        r = pg.evaluate("""()=>{T.reset();const p=T.item(10,{na:1});p.pk=[{c:'CTN123',n:10,pr:90,mpr:80}];cust=null;scan('CTN123');const a=calc();cust=T.customer();const b=calc();
            cart=[];cust=null;p.pk=[{c:'CTN124',n:10,mpr:85}];scan('CTN124');const c=calc();cust=T.customer();const d=calc();cart=[];cust=null;p.pk=[];return{a:a.sub-a.d,b:b.sub-b.d,c:c.sub-c.d,d:d.sub-d.d}}""")
        check('Carton barcode: everyone pays the carton price, members pay the member carton price', abs(r['a'] - 90) < .01 and abs(r['b'] - 80) < .01, r)
        check('Carton barcode with only a member price: others pay 10 × the single price', abs(r['c'] - 100) < .01 and abs(r['d'] - 85) < .01, r)
        # 25. timesheets: any period, employee groups, PDF on one sheet or a page per employee
        r = pg.evaluate("""()=>{const t0=S.tc;S.tc={};const y=new Date().getFullYear(),L=S.locs[0].id,sh=(n,m,d)=>{const a=new Date(y,m,d,9).getTime();S.tc[n+m+d]={by:n,loc:L,in:a,out:a+8*36e5,sig:1}};
            sh('Ana',0,5);sh('Ana',1,6);sh('Ben',1,7);sh('Cy',0,8);S.tsg=[{n:'Morning',m:['Ana','Ben']}];
            TSR={per:'year',from:'',to:'',who:'all'};const all=weekShifts().length;TSR.who='g:Morning';const grp=weekShifts().length;TSR.who='u:Ben';const one=weekShifts().length;
            TSR={per:'custom',from:y+'-01-01',to:y+'-01-31',who:'all'};const jan=weekShifts().length;
            TSR={per:'year',from:'',to:'',who:'all'};setView('time');const scr=document.body.textContent;const each=(tsPdfHtml('each',1,1).match(/<section>/g)||[]).length,one2=(tsPdfHtml('one',1,0).match(/<section>/g)||[]).length,h=tsPdfHtml('each',1,1);
            S.tc=t0;S.tsg=[];TSR={per:'week',from:'',to:'',who:'all'};setView('dashboard');return{all,grp,one,jan,each,one2,ana:/Ana/.test(h)&&/16\\.00/.test(h),scr:/Days worked/.test(scr)&&/Export PDF/.test(scr)}}""")
        check('Timesheets: this year, a saved group, one employee and picked dates each show the right shifts', r['all'] == 4 and r['grp'] == 3 and r['one'] == 1 and r['jan'] == 2, r)
        check('Timesheets PDF: everyone on one sheet, or a page for each employee with their hours', r['each'] == 3 and r['one2'] == 1 and r['ana'] and r['scr'], r)
        r = pg.evaluate("""()=>{const t0=S.tc,l0=S.locs.slice();if(S.locs.length<2)S.locs.push({id:'tst2',name:'Second store'});const A=S.locs[0].id,B=S.locs[1].id,y=new Date().getFullYear();S.tc={};
            const sh=(n,l,d)=>{const a=new Date(y,0,d,9).getTime();S.tc[n+l+d]={by:n,loc:l,in:a,out:a+4*36e5,sig:1}};sh('Ana',A,5);sh('Ana',B,6);sh('Ben',B,7);
            TSR={per:'year',from:'',to:'',who:'all',bs:1};setView('time');const t=document.body.textContent;const st=(tsPdfHtml('store',1,0).match(/<section>/g)||[]).length,se=(tsPdfHtml('se',1,0).match(/<section>/g)||[]).length;
            S.tc=t0;S.locs=l0;TSR={per:'week',from:'',to:'',who:'all',bs:0};setView('dashboard');return{st,se,scr:t.includes(locName(A))&&/Separate by store/.test(t)}}""")
        check('Timesheets by store: on screen, a PDF page per store, or per store then per employee', r['st'] == 2 and r['se'] == 3 and r['scr'], r)
        for w, h, n in [(820, 1180, 'ipad'), (390, 844, 'phone')]:
            pg.set_viewport_size({'width': w, 'height': h}); pg.evaluate("()=>{T.reset();setView('sell');const p=T.item(4.5);add(p.id,1)}"); time.sleep(.4); pg.screenshot(path=f'/tmp/reg_{n}.png')
        pg.set_viewport_size({'width': 1280, 'height': 900}); pg.evaluate("()=>{cart=[];render()}")

        check('No JavaScript errors during the checks', not errors, errors[:5])
        b.close()
    httpd.shutdown()
    failed = [n for n, ok, _ in results if not ok]
    print(f'\n{len(results) - len(failed)} of {len(results)} checks passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
