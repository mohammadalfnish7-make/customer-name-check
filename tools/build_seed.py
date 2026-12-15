"""Build data/seed.json from the Odoo export + 1C name list prepared earlier.
Usage: python tools/build_seed.py <master_rows.json> <odoo_partners.json> data/seed.json"""
import json, re, sys, collections
rows_f, partners_f, out_f = sys.argv[1:4]
R = json.load(open(rows_f)); P = json.load(open(partners_f))
_MK = re.compile(r'\b(TL|EM|MO)\s*-?\s*0*(\d+)(?:\s*-\s*(\d{1,2})\b(?!\d))?', re.I)
def marks(s): return [f'{p.upper()}{int(n)}' + (f'-{x}' if x else '') for p, n, x in _MK.findall(s or '')]
norm = lambda s: re.sub(r'[^a-z0-9а-яё]', '', (s or '').lower())
idx = collections.defaultdict(list)
for p in P:
    if not p.get('name') or p.get('parent_id'): continue
    for k in set(marks(p['name']) + marks(p.get('ref') or '')): idx[k].append(p)
    idx['N:' + norm(p['name'])].append(p)
out = []
for r in R:
    recs = [dict(id=p['id'], name=p['name'],
                 salesperson=(p.get('user_id') or [None, ''])[1],
                 company=(p.get('company_id') or [None, 'shared'])[1]) for p in idx.get(r['key'], [])]
    out.append(dict(code='' if r['code'] == '—' else r['shown'], key=r['key'], c1_name=r['c1'], odoo_name=r['odoo'],
                    list_name=r['lst'], phone=r['phone'], current_sp=sorted(r['cur']), invoices_6m=r['n6'],
                    last_invoice=r['last'], odoo_records=recs))
json.dump(out, open(out_f, 'w'), ensure_ascii=False, indent=1)
print(len(out), 'customers ->', out_f)
