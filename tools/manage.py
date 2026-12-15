"""Admin commands.
  python tools/manage.py load-seed data/seed.json     # load customers (only into an empty table)
  python tools/manage.py create-users                 # salespeople + admin, prints passwords ONCE
  python tools/manage.py reset-password <username>
  python tools/manage.py import-db < check.db          # replace the database (checked first; old one kept as .bak)
Uses DATA_DIR (default ./data)."""
import json, os, secrets, sqlite3, sys
from pathlib import Path
from argon2 import PasswordHasher
DATA = Path(os.environ.get("DATA_DIR", Path(__file__).resolve().parent.parent / "data"))
os.environ.setdefault("SESSION_SECRET", "x" * 32)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.main import SCHEMA, now  # noqa
SALES = ['Rustam', 'Ruslan', 'Baha', 'Kamila', 'Khamza', 'Oktay', 'Amjad', 'MK - Manager', 'Abdullah', 'Ali',
         'Ameer', 'Junaid']
ph = PasswordHasher()
ABC = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
def pw():  # 8 random characters, shown as XXXX-XXXX; login ignores case, spaces
    c = "".join(secrets.choice(ABC) for _ in range(8))
    return c[:4] + "-" + c[4:]
DATA.mkdir(parents=True, exist_ok=True)
if sys.argv[1:2] == ["import-db"]:
    tmp = DATA / "import.tmp"
    tmp.write_bytes(sys.stdin.buffer.read())
    try:
        t = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
        n_c = t.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
        n_u = t.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        t.close()
    except sqlite3.Error as e:
        tmp.unlink(); sys.exit(f"Not a valid customer-check database: {e}")
    db = DATA / "check.db"
    if db.exists(): db.replace(DATA / "check.db.bak")
    tmp.replace(db)
    print(f"imported: {n_c} customers, {n_u} users. Restart the app.")
    sys.exit(0)
con = sqlite3.connect(DATA / "check.db"); con.executescript(SCHEMA)
cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "load-seed":
    if con.execute("SELECT COUNT(*) FROM customers").fetchone()[0]:
        sys.exit("Customers already loaded. Not touching them.")
    for c in json.load(open(sys.argv[2])):
        con.execute("INSERT INTO customers(code,ckey,c1_name,odoo_name,list_name,phone,current_sp,invoices_6m,"
                    "last_invoice,odoo_records) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (c["code"], c["key"], c["c1_name"], c["odoo_name"], c["list_name"], c["phone"],
                     json.dumps(c["current_sp"]), c["invoices_6m"], c["last_invoice"],
                     json.dumps(c["odoo_records"], ensure_ascii=False)))
    con.execute("INSERT INTO audit(ts,username,action,detail) VALUES(?,?,?,?)", (now(), "system", "load_seed", sys.argv[2]))
    print("loaded", con.execute("SELECT COUNT(*) FROM customers").fetchone()[0])
elif cmd == "create-users":
    print("name\tcode   (give each person only their own code; it is not stored anywhere readable)")
    for sp in SALES + ["Admin"]:
        user = "mk" if sp == "MK - Manager" else sp.lower()
        if con.execute("SELECT 1 FROM users WHERE username=?", (user,)).fetchone(): continue
        p = pw()
        con.execute("INSERT INTO users(username,display,role,sp_name,pw_hash) VALUES(?,?,?,?,?)",
                    (user, sp, "admin" if sp == "Admin" else "sales", None if sp == "Admin" else sp, ph.hash(p.upper())))
        print(f"{sp}\t{p}")
elif cmd == "reset-password":
    p = pw()
    n = con.execute("UPDATE users SET pw_hash=?, failed=0, locked_until=NULL WHERE username=?", (ph.hash(p.upper()), sys.argv[2])).rowcount
    print(f"{sys.argv[2]}\t{p}" if n else "no such user. Use: rustam, ruslan, baha, kamila, khamza, oktay, amjad, mk, abdullah, ali, ameer, junaid, admin")
else:
    print(__doc__)
con.commit()
