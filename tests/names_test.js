// Catches a mistake that slips past the syntax check: two functions with the same name in index.html.
// The second one silently replaces the first, so a button for one feature runs the other (this happened three times).
// Also checks that every button's onclick starts with a function that exists.
// Run: node tests/names_test.js   (exits 1 if anything is wrong)
const fs = require('fs'), path = require('path');
const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
const js = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]).join('\n');
let pass = 0, fail = 0;
const ok = (name, c, info) => { if (c) { pass++; console.log('PASS ' + name); } else { fail++; console.log('FAIL ' + name + (info ? '  ->  ' + info : '')); } };

// every "function name(" anywhere (Bill Bex declares its functions at the top level)
const fns = new Map();
for (const m of js.matchAll(/(?:^|[^.\w$])function\s+([A-Za-z_$][\w$]*)\s*\(/g)) fns.set(m[1], (fns.get(m[1]) || 0) + 1);
const dups = [...fns].filter(([, n]) => n > 1).map(([k, n]) => k + ' (' + n + ' times)');
ok('No two functions share a name', !dups.length, dups.join(', '));

// top-level const / let / var names (at the start of a line) that are also function names
const vars = new Set();
for (const m of js.matchAll(/^(?:const|let|var)\s+([A-Za-z_$][\w$]*)/gm)) vars.add(m[1]);
for (const m of js.matchAll(/^(?:const|let|var)\s+[^;\n]*?,\s*([A-Za-z_$][\w$]*)\s*=/gm)) vars.add(m[1]);
const both = [...vars].filter(v => fns.has(v));
ok('No name is both a function and a variable', !both.length, both.join(', '));

// onclick="name(...)" must call something that exists
const known = new Set([...fns.keys(), ...vars, 'event', 'this', 'confirm', 'alert', 'history', 'location', 'window', 'document', 'navigator', 'setTimeout', 'clearTimeout', 'if', 'return', 'print', 'open', 'scrollTo', 'Object', 'JSON', 'Math', 'Promise', 'console', 'Array', 'Number', 'String', 'encodeURIComponent', 'fetch', 'localStorage', 'sessionStorage', 'matchMedia', 'Date']);
const missing = new Set();
for (const m of html.matchAll(/on(?:click|change|input|keydown|submit)="\s*([A-Za-z_$][\w$]*)\s*\(/g)) if (!known.has(m[1])) missing.add(m[1]);
ok('Every button calls a function that exists', !missing.size, [...missing].join(', '));

console.log(`\n${pass} of ${pass + fail} name checks passed`);
process.exit(fail ? 1 : 0);
