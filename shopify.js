// Shopify: keep the items ticked "Sell online" + "Shopify" in a Shopify shop, with name, price, barcode, picture and stock.
// One way, like WooCommerce: Bill Bex is the source of truth. Items unticked later become Draft in Shopify.
//
// Setup (Settings › Sales Channels & Labels › Online selling › Shopify): the shop address (yourshop.myshopify.com) and an Admin API access token from a
// Shopify custom app with the write_products, write_inventory and read_locations scopes. The token is kept on the server only
// (pos_shop, encrypted with seal) and never sent back to a browser. Which Bill Bex store's prices and stock go to which Shopify location.
// Sends only items that changed since the last sync (a fingerprint per item), every 30 minutes and soon after changes.
const crypto = require('crypto');

const VER = '2026-10';
const SQL = `CREATE TABLE IF NOT EXISTS pos_shop (k text PRIMARY KEY, v text NOT NULL, at bigint NOT NULL)`;
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const okShop = s => /^[a-z0-9][a-z0-9-]{0,60}\.myshopify\.com$/.test(s);

module.exports = function shopify(H) {
  // H: { pool, getDoc, seal, unseal, biz, audit, ipOf, publicUrl, forEachBiz }
  const q = (s, a) => H.pool.query(s, a), ready = new Set(), busy = new Set(), soon = new Map();
  const init = async () => { if (!ready.has(H.biz())) { await q(SQL); ready.add(H.biz()); } };
  const get = async k => { await init(); const r = await q('SELECT v FROM pos_shop WHERE k=$1', [k]); return r.rows[0] ? JSON.parse(r.rows[0].v) : null; };
  const put = async (k, v) => { await init(); await q('INSERT INTO pos_shop (k,v,at) VALUES ($1,$2,$3) ON CONFLICT (k) DO UPDATE SET v=EXCLUDED.v,at=EXCLUDED.at', [k, JSON.stringify(v), Date.now()]); };
  const isOn = async () => !!((await H.getDoc(q, 'pos_g')) || {}).shopOn; // an admin turned Shopify on in Settings
  const base = c => (process.env.SHOPIFY_TEST_URL && process.env.NODE_ENV !== 'production') ? process.env.SHOPIFY_TEST_URL : 'https://' + c.shop;

  async function gql(c, query, variables) {
    const tok = c.tok ? (H.unseal(c.tok) || {}).t : ''; if (!tok) throw new Error('Connect Shopify first');
    const r = await fetch(base(c) + '/admin/api/' + VER + '/graphql.json', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Shopify-Access-Token': tok }, body: JSON.stringify({ query, variables }), signal: AbortSignal.timeout(25000) });
    const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch (e) {}
    if (r.status === 401 || r.status === 403) throw new Error('Shopify refused the access token. Check it and its permissions (write_products, write_inventory, read_locations).');
    if (!r.ok || !j) throw new Error('Shopify said ' + r.status + (j && j.errors ? ': ' + JSON.stringify(j.errors).slice(0, 160) : ''));
    if (j.errors && j.errors.length) throw new Error('Shopify: ' + String(j.errors[0].message || '').slice(0, 200));
    return j.data;
  }

  const SET = `mutation ($input: ProductSetInput!, $id: ProductSetIdentifiers) {
    productSet(synchronous: true, input: $input, identifier: $id) {
      product { id variants(first: 1) { nodes { id inventoryItem { id } } } }
      userErrors { field message } } }`;
  const INV = `mutation ($input: InventorySetQuantitiesInput!, $key: String!) {
    inventorySetQuantities(input: $input) @idempotent(key: $key) { userErrors { field message } } }`;

  async function sync() {
    const b = H.biz(); if (busy.has(b)) return (await get('last')) || null; busy.add(b);
    let last;
    try {
      if (!(await isOn())) throw new Error('Shopify is turned off in Settings');
      const c = await get('cfg'); if (!c || !c.tok || !c.loc || !c.sloc) throw new Error('Choose the Bill Bex store and the Shopify location first');
      const g = (await H.getDoc(q, 'pos_g')) || {}, L = (await H.getDoc(q, 'pos_L_' + c.loc)) || {}, pub = H.publicUrl;
      let sent = 0, drafts = 0, same = 0; const errors = [];
      const maps = new Map((await q("SELECT k,v FROM pos_shop WHERE k LIKE 'map|%'")).rows.map(r => [r.k.slice(4), JSON.parse(r.v)]));
      for (const p of (Array.isArray(g.products) ? g.products : []).filter(isObj)) {
        const want = !!(p.web && (p.ch || []).includes('shopify')), m = maps.get(String(p.id));
        if (!want && !(m && m.gid && m.st !== 'DRAFT')) continue;
        const price = p.wp != null ? p.wp : ((L.price || {})[p.id] != null ? L.price[p.id] : p.base);
        const stock = p.nt ? null : Math.max(0, Math.floor(Number((L.stock || {})[p.id]) || 0)), st = want ? 'ACTIVE' : 'DRAFT', bc = (Array.isArray(p.bc) ? p.bc : [])[0] || '';
        const fp = crypto.createHash('sha1').update(JSON.stringify([p.name, Number(price || 0).toFixed(2), bc, p.desc || '', p.img || '', stock, st])).digest('hex');
        if (m && m.fp === fp) { same++; continue; }
        const input = { title: String(p.name || 'Item').slice(0, 255), status: st, ...(m && m.gid ? {} : { handle: 'billbex-' + p.id }), ...(p.desc ? { descriptionHtml: String(p.desc).replace(/[<>]/g, '').slice(0, 5000) } : {}),
          productOptions: [{ name: 'Title', values: [{ name: 'Default Title' }] }],
          variants: [{ optionValues: [{ optionName: 'Title', name: 'Default Title' }], price: Number(price || 0).toFixed(2), sku: 'POS-' + p.id, ...(bc ? { barcode: bc } : {}), inventoryItem: { tracked: !p.nt } }],
          ...(p.img && pub ? { files: [{ originalSource: pub + '/img/' + p.id + '.jpg?v=' + p.img, alt: String(p.name || '').slice(0, 100), contentType: 'IMAGE' }] } : {}) };
        try {
          const d = await gql(c, SET, { input, id: m && m.gid ? { id: m.gid } : null }), r = d && d.productSet;
          if (!r || (r.userErrors && r.userErrors.length)) throw new Error((r && r.userErrors[0] && r.userErrors[0].message) || 'not saved');
          const v = r.product && r.product.variants && r.product.variants.nodes[0], inv = v && v.inventoryItem && v.inventoryItem.id;
          if (stock != null && inv) {
            const x = await gql(c, INV, { key: crypto.randomUUID(), input: { name: 'available', reason: 'correction', referenceDocumentUri: 'billbex://stock/' + p.id, quantities: [{ inventoryItemId: inv, locationId: c.sloc, quantity: stock, changeFromQuantity: null }] } });
            const ue = x && x.inventorySetQuantities && x.inventorySetQuantities.userErrors; if (ue && ue.length) throw new Error('stock: ' + ue[0].message);
          }
          await put('map|' + p.id, { gid: r.product.id, fp, img: p.img || (m && m.img) || '', st });
          if (want) sent++; else drafts++;
        } catch (e) { errors.push(String(p.name).slice(0, 40) + ': ' + e.message); if (errors.length >= 5) break; }
      }
      last = { at: Date.now(), ok: !errors.length, sent, drafts, same, error: errors[0] || '', errors };
    } catch (e) { last = { at: Date.now(), ok: false, error: e.message }; }
    finally { busy.delete(b); }
    await put('last', last).catch(() => {});
    return last;
  }
  const later = () => { const b = H.biz(); clearTimeout(soon.get(b)); soon.set(b, setTimeout(() => H.forEachBiz(async () => { if (H.biz() === b && (await get('cfg')) && (await isOn())) await sync(); }), 30000)); };
  setInterval(() => H.forEachBiz(async () => { try { const c = await get('cfg'); if (c && c.tok && c.sloc && (await isOn())) await sync(); } catch (e) { console.error('shopify', e.message); } }), 30 * 6e4).unref();

  return {
    sync, later,
    // POST /api/shopify {a: status | connect | locations | set | sync | off}
    route: async (req, b, who) => {
      if (!who || who.role !== 'admin') return [403, { error: 'Admin access needed' }];
      const a = String(b.a || ''), c = await get('cfg');
      if (a === 'status') return [200, { on: !!(c && c.tok), shop: c ? c.shop : '', loc: c ? c.loc : '', sloc: c ? c.sloc : '', slocName: c ? c.slocName || '' : '', last: await get('last') }];
      if (a !== 'status' && a !== 'off' && !(await isOn())) return [200, { error: 'Turn Shopify on in Settings first' }];
      if (a === 'connect') {
        const shop = String(b.shop || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''), tok = String(b.token || '').trim();
        if (!okShop(shop)) return [200, { error: 'Enter the shop address ending in .myshopify.com' }];
        if (!/^shpat_[A-Za-z0-9]{20,80}$/.test(tok) && !(process.env.SHOPIFY_TEST_URL && process.env.NODE_ENV !== 'production')) return [200, { error: 'The Admin API access token starts with shpat_' }];
        const n = { shop, tok: H.seal({ t: tok }), loc: (c && c.loc) || '', sloc: '', slocName: '' };
        try { await gql(n, '{ shop { name } }'); } catch (e) { return [200, { error: e.message }]; }
        await put('cfg', n); await H.audit('shopify-connect', who.n, H.ipOf(req), shop); return [200, { ok: 1 }];
      }
      if (!c || !c.tok) return [200, { error: 'Connect Shopify first' }];
      if (a === 'locations') { try { const d = await gql(c, '{ locations(first: 30) { nodes { id name } } }'); return [200, { locs: (d.locations.nodes || []).map(x => ({ id: x.id, name: x.name })) }]; } catch (e) { return [200, { error: e.message }]; } }
      if (a === 'set') {
        const sloc = String(b.sloc || ''); if (!/^gid:\/\/shopify\/Location\/\d+$/.test(sloc)) return [200, { error: 'Choose a Shopify location' }];
        await put('cfg', { ...c, loc: String(b.loc || '').slice(0, 60), sloc, slocName: String(b.slocName || '').slice(0, 80) }); return [200, { ok: 1 }];
      }
      if (a === 'sync') return [200, { last: await sync() }];
      if (a === 'off') { await q("DELETE FROM pos_shop WHERE k='cfg'"); await H.audit('shopify-off', who.n, H.ipOf(req), c.shop); return [200, { ok: 1 }]; }
      return [400, { error: 'Unknown action' }];
    },
  };
};
