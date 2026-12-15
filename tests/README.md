# Bill Bex automatic checks

These run on GitHub for every pull request (see `.github/workflows/checks.yml`). A green tick means it's safe to merge;
a red X means something broke. Render only deploys changes on `main` after these checks pass (`autoDeployTrigger: checksPass`).

| File | What it checks |
|---|---|
| `browser_test.py` | The real till page in a browser with demo data: every screen opens, totals and tax, deals, member prices, ID check, cash sale, stock, loyalty points, refunds, reports, Volume, end of day, barcodes, purchase orders, employee limits |
| `barcode_test.js` | The phone-camera barcode reader: every barcode type upside down, sideways, blurry, noisy and faint; no false reads; UPC-E conversion |
| `offline_test.py` | With the real server: internet off, sales kept on the till through a reload, offline PIN sign-in, back online, every sale arrives once and stock is right; a save sent twice counts once |
| `server_test.js` | The real server starts against an empty Postgres database and serves its pages; data and the owner page need a sign-in |

Run them yourself: `node tests/barcode_test.js`, `python tests/browser_test.py`,
`DATABASE_URL=postgres://... node tests/server_test.js` (after `npm install`).

When you add a feature, add a check for it here.

Render deploys `main` by itself after these checks pass (Render's GitHub app is installed on this repository).
