"""Customer name & salesperson check.

Salespeople log in, see their own customers (plus customers with no salesperson),
confirm "this is my customer" and pick the correct name. The admin reviews the
answers, approves a final name + salesperson per customer, and exports the
approved changes. Nothing is written to Odoo or 1C from here.
"""
import datetime as dt
import io
import json
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

DATA = Path(os.environ.get("DATA_DIR", Path(__file__).resolve().parent.parent / "data"))
DB = DATA / "check.db"
SECRET = os.environ.get("SESSION_SECRET") or ""
if len(SECRET) < 32:
    raise SystemExit("Set SESSION_SECRET (at least 32 characters).")

ph = PasswordHasher()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=SECRET, max_age=8 * 3600, same_site="lax",
                   https_only=os.environ.get("HTTPS_ONLY", "1") == "1")
tpl = Jinja2Templates(directory=Path(__file__).parent / "templates")

NAME_CHOICES = {"1c": "Name in 1C", "odoo": "Name in Odoo", "list": "Name in sales list", "other": "Other (typed)"}


# ---------------------------------------------------------------- database
@contextmanager
def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    try:
        yield con
        con.commit()
    finally:
        con.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, display TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('sales','admin')), sp_name TEXT, pw_hash TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, failed INTEGER NOT NULL DEFAULT 0, locked_until TEXT);
CREATE TABLE IF NOT EXISTS customers(
  id INTEGER PRIMARY KEY, code TEXT, ckey TEXT UNIQUE NOT NULL, c1_name TEXT, odoo_name TEXT,
  list_name TEXT, phone TEXT, current_sp TEXT NOT NULL, invoices_6m INTEGER, last_invoice TEXT,
  odoo_records TEXT NOT NULL,
  final_sp TEXT, final_name TEXT, approved_by TEXT, approved_at TEXT);
CREATE TABLE IF NOT EXISTS answers(
  customer_id INTEGER NOT NULL REFERENCES customers(id), user_id INTEGER NOT NULL REFERENCES users(id),
  is_mine TEXT NOT NULL CHECK(is_mine IN ('yes','no','other')), other_sp TEXT,
  name_choice TEXT CHECK(name_choice IN ('1c','odoo','list','other')), name_text TEXT, note TEXT,
  updated_at TEXT NOT NULL, PRIMARY KEY(customer_id, user_id));
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, username TEXT NOT NULL, action TEXT NOT NULL,
  customer_id INTEGER, detail TEXT);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit is append-only'); END;
"""


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def log(con, user, action, cid=None, **detail):
    con.execute("INSERT INTO audit(ts,username,action,customer_id,detail) VALUES(?,?,?,?,?)",
                (now(), user, action, cid, json.dumps(detail, ensure_ascii=False) if detail else None))


@app.on_event("startup")
def init():
    DATA.mkdir(parents=True, exist_ok=True)
    first_load()
    with db() as con:
        con.executescript(SCHEMA)


SEED = Path(__file__).resolve().parent.parent / "seed" / "check.db.enc"
LOAD_STATUS = ""  # shown on the login page while nobody can log in


def note(msg):
    global LOAD_STATUS
    LOAD_STATUS = msg
    print("first load: " + msg, flush=True)


def first_load():
    """One time only: if the database has no people yet, load the encrypted starting database
    shipped in seed/ (key in env SEED_KEY). Never runs again once people exist, so answers are safe."""
    if DB.exists():
        try:
            con = sqlite3.connect(DB)
            n = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            con.close()
            if n:
                return
        except sqlite3.Error:
            pass  # empty / new file: no users table yet
    key = os.environ.get("SEED_KEY", "").strip().strip("'\"").strip()
    if not SEED.exists():
        return note("Data file seed/check.db.enc is missing from this deploy. / Файл данных seed/check.db.enc отсутствует.")
    if not key:
        return note("SEED_KEY is not set in Coolify. / SEED_KEY не указан в Coolify.")
    from cryptography.fernet import Fernet, InvalidToken
    try:
        raw = Fernet(key.encode()).decrypt(SEED.read_bytes())
    except (InvalidToken, ValueError):
        return note(f"SEED_KEY is wrong: it has {len(key)} characters, it should have 44. / "
                    f"SEED_KEY неверный: {len(key)} символов, должно быть 44.")
    tmp = DATA / "seed.tmp"
    tmp.write_bytes(raw)
    t = sqlite3.connect(tmp)
    n_c = t.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
    n_u = t.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    t.execute("INSERT INTO audit(ts,username,action,detail) VALUES(?,?,?,?)",
              (now(), "system", "first_load", f"{n_c} customers, {n_u} users"))
    t.commit()
    t.close()
    tmp.replace(DB)
    note(f"loaded {n_c} customers and {n_u} people")


def clean(s, n=200):
    return re.sub(r"\s+", " ", (s or "")).strip()[:n]


def salespeople(con):
    return [r["sp_name"] for r in con.execute(
        "SELECT sp_name FROM users WHERE role='sales' AND active=1 ORDER BY id")]


# ---------------------------------------------------------------- auth
def current_user(request: Request):
    uid = request.session.get("uid")
    if not uid:
        return None
    with db() as con:
        u = con.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
    return dict(u) if u else None


def need(request: Request, role=None):
    u = current_user(request)
    if not u:
        raise HTTPException(303, headers={"Location": "/login"})
    if role and u["role"] != role:
        raise HTTPException(403, "Not allowed. / Нет доступа.")
    return u


def csrf_token(request: Request):
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(24)
    return request.session["csrf"]


def check_csrf(request: Request, token: str):
    if not token or not secrets.compare_digest(token, request.session.get("csrf", "")):
        raise HTTPException(400, "Form expired. Go back, reload the page and try again. / Форма устарела. Вернитесь, обновите страницу и попробуйте снова.")


def render(request, name, **ctx):
    ctx.update(request=request, user=current_user(request), csrf=csrf_token(request))
    resp = tpl.TemplateResponse(request, name, ctx)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.middleware("http")
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                               "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    ppl = people()
    return render(request, "login.html", error=None, people=ppl, setup=None if ppl else (LOAD_STATUS or "No people in the database. / В базе нет пользователей."))


def people():
    with db() as con:
        return [dict(r) for r in con.execute(
            "SELECT username, display FROM users WHERE active=1 ORDER BY role DESC, display")]


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), csrf: str = Form("")):
    check_csrf(request, csrf)
    username = clean(username, 50).lower()
    with db() as con:
        u = con.execute("SELECT * FROM users WHERE username=? AND active=1", (username,)).fetchone()
        t = dt.datetime.now(dt.timezone.utc)
        if u and u["locked_until"] and dt.datetime.fromisoformat(u["locked_until"]) > t:
            return render(request, "login.html", people=people(), error="Too many wrong codes. Try again in 15 minutes. / "
                                                       "Слишком много попыток. Попробуйте через 15 минут.")
        ok = False
        if u:
            try:
                ok = ph.verify(u["pw_hash"], password.strip().upper().replace(" ", ""))
            except VerifyMismatchError:
                ok = False
        if not ok:
            if u:
                failed = u["failed"] + 1
                lock = (t + dt.timedelta(minutes=15)).isoformat() if failed >= 5 else None
                con.execute("UPDATE users SET failed=?, locked_until=? WHERE id=?",
                            (0 if lock else failed, lock, u["id"]))
                log(con, username, "login_failed")
            return render(request, "login.html", people=people(), error="Wrong code. / Неверный код.")
        con.execute("UPDATE users SET failed=0, locked_until=NULL WHERE id=?", (u["id"],))
        log(con, username, "login")
    request.session.clear()
    request.session["uid"] = u["id"]
    return RedirectResponse("/admin" if u["role"] == "admin" else "/", 303)


@app.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    request.session.clear()
    return RedirectResponse("/login", 303)


# ---------------------------------------------------------------- salesperson
def visible_to(con, sp):
    """My customers + customers without salesperson + customers someone said are mine."""
    rows = con.execute("SELECT * FROM customers ORDER BY id").fetchall()
    pointed = {r["customer_id"] for r in con.execute(
        "SELECT customer_id FROM answers WHERE is_mine='other' AND other_sp=?", (sp,))}
    mine, nobody = [], []
    for r in rows:
        cur = json.loads(r["current_sp"])
        if sp in cur or r["id"] in pointed:
            mine.append(r)
        elif not cur:
            nobody.append(r)
    return mine, nobody


@app.get("/", response_class=HTMLResponse)
def home(request: Request, tab: str = "mine"):
    u = need(request)
    if u["role"] == "admin":
        return RedirectResponse("/admin", 303)
    with db() as con:
        mine, nobody = visible_to(con, u["sp_name"])
        ans = {r["customer_id"]: dict(r) for r in con.execute("SELECT * FROM answers WHERE user_id=?", (u["id"],))}
        sps = [s for s in salespeople(con) if s != u["sp_name"]]
    shown = nobody if tab == "nobody" else mine
    cust = [dict(r, current_sp=json.loads(r["current_sp"])) for r in shown]
    stat = lambda lst: (sum(1 for r in lst if r["id"] in ans), len(lst))
    return render(request, "sales.html", tab=tab, customers=cust, ans=ans, sps=sps,
                  mine_stat=stat(mine), nobody_stat=stat(nobody))


@app.post("/answer/{cid}")
def answer(request: Request, cid: int, csrf: str = Form(""), is_mine: str = Form(""), other_sp: str = Form(""),
           name_choice: str = Form(""), name_text: str = Form(""), note: str = Form(""), tab: str = Form("mine")):
    u = need(request, "sales")
    check_csrf(request, csrf)
    tab = "nobody" if tab == "nobody" else "mine"
    with db() as con:
        mine, nobody = visible_to(con, u["sp_name"])
        if cid not in {r["id"] for r in mine + nobody}:
            raise HTTPException(403, "This is not your customer. / Это не ваш клиент.")
        if is_mine not in ("yes", "no", "other"):
            raise HTTPException(400, "Choose: mine / not mine / belongs to another salesperson. / Выберите: мой / не мой / клиент другого менеджера.")
        other_sp = clean(other_sp, 50)
        if is_mine == "other" and other_sp not in salespeople(con):
            raise HTTPException(400, "Choose which salesperson this customer belongs to. / Выберите, чей это клиент.")
        if is_mine != "other":
            other_sp = None
        name_text = clean(name_text)
        if is_mine == "yes":
            if name_choice not in NAME_CHOICES:
                raise HTTPException(400, "Choose the correct name. / Выберите правильное имя.")
            if name_choice == "other" and len(name_text) < 3:
                raise HTTPException(400, "Type the correct name. / Напишите правильное имя.")
        else:
            name_choice = name_choice if name_choice in NAME_CHOICES else None
        if name_choice != "other":
            name_text = None
        row = (cid, u["id"], is_mine, other_sp, name_choice, name_text, clean(note, 500), now())
        old = con.execute("SELECT * FROM answers WHERE customer_id=? AND user_id=?", (cid, u["id"])).fetchone()
        con.execute("INSERT OR REPLACE INTO answers VALUES(?,?,?,?,?,?,?,?)", row)
        log(con, u["username"], "answer", cid, is_mine=is_mine, other_sp=other_sp, name_choice=name_choice,
            name_text=name_text, note=row[6], previous=dict(old) if old else None)
    return RedirectResponse(f"/?tab={tab}&saved={cid}#c{cid}", 303)


# ---------------------------------------------------------------- admin
def name_of(c, choice, text):
    return {"1c": c["c1_name"], "odoo": c["odoo_name"], "list": c["list_name"], "other": text}.get(choice) or ""


def analyse(con):
    """Per customer: answers, suggested owner/name, status."""
    users = {r["id"]: dict(r) for r in con.execute("SELECT * FROM users")}
    by_c = {}
    for a in con.execute("SELECT * FROM answers ORDER BY updated_at"):
        a = dict(a)
        a["sp"] = users[a["user_id"]]["sp_name"]
        by_c.setdefault(a["customer_id"], []).append(a)
    out = []
    for c in con.execute("SELECT * FROM customers ORDER BY id"):
        c = dict(c)
        c["current_sp"] = json.loads(c["current_sp"])
        c["odoo_records"] = json.loads(c["odoo_records"])
        ans = by_c.get(c["id"], [])
        owners = sorted({a["sp"] for a in ans if a["is_mine"] == "yes"})
        pointed = sorted({a["other_sp"] for a in ans if a["is_mine"] == "other"})
        names = sorted({clean(name_of(c, a["name_choice"], a["name_text"])) for a in ans
                        if a["is_mine"] == "yes" and a["name_choice"]})
        problems = []
        if len(owners) > 1:
            problems.append("More than one salesperson says it is theirs")
        if owners and any(p not in owners for p in pointed):
            problems.append("Someone says it belongs to another salesperson")
        if len(names) > 1:
            problems.append("Different names chosen")
        if c["code"] and names and c["code"].upper().replace(" ", "") not in names[0].upper().replace(" ", ""):
            problems.append("Chosen name does not contain the code")
        if len(c["odoo_records"]) > 1:
            problems.append(f"{len(c['odoo_records'])} Odoo records for this code")
        if c["approved_at"]:
            status = "approved"
        elif not ans:
            status = "waiting"
        elif any("Odoo records" not in p for p in problems):
            status = "conflict"
        elif owners:
            status = "ready"
        else:
            status = "unclaimed"  # answered, but nobody said "mine"
        c.update(answers=ans, owners=owners, pointed=pointed, names=names, problems=problems, status=status,
                 suggest_sp=owners[0] if len(owners) == 1 else (pointed[0] if len(pointed) == 1 and not owners else ""),
                 suggest_name=names[0] if len(names) == 1 else "")
        out.append(c)
    return out


STATUS = {"waiting": "Not answered", "unclaimed": "Nobody says mine", "conflict": "Conflict",
          "ready": "Ready to approve", "approved": "Approved"}


@app.get("/admin", response_class=HTMLResponse)
def admin(request: Request, status: str = "", q: str = ""):
    need(request, "admin")
    with db() as con:
        cs = analyse(con)
        sps = salespeople(con)
        users = con.execute("SELECT id, sp_name FROM users WHERE role='sales'").fetchall()
        done = {r["user_id"]: r["n"] for r in con.execute("SELECT user_id, COUNT(*) n FROM answers GROUP BY user_id")}
    prog = []
    for u in users:
        own = [c for c in cs if u["sp_name"] in c["current_sp"]]
        own_done = sum(1 for c in own if any(a["user_id"] == u["id"] for a in c["answers"]))
        prog.append(dict(sp=u["sp_name"], own=len(own), own_done=own_done, total=done.get(u["id"], 0)))
    counts = {k: sum(1 for c in cs if c["status"] == k) for k in STATUS}
    rows = [c for c in cs if (not status or c["status"] == status)]
    if q:
        ql = q.lower()
        rows = [c for c in rows if ql in " ".join(str(c[k] or "") for k in ("code", "c1_name", "odoo_name", "list_name", "phone")).lower()]
    return render(request, "admin.html", rows=rows, counts=counts, STATUS=STATUS, status=status, q=q, prog=prog, sps=sps)


@app.get("/admin/c/{cid}", response_class=HTMLResponse)
def admin_customer(request: Request, cid: int, error: str = ""):
    need(request, "admin")
    with db() as con:
        c = next((x for x in analyse(con) if x["id"] == cid), None)
        if not c:
            raise HTTPException(404, "Not found. / Не найдено.")
        hist = con.execute("SELECT * FROM audit WHERE customer_id=? ORDER BY id DESC", (cid,)).fetchall()
        sps = salespeople(con)
    return render(request, "admin_customer.html", c=c, hist=hist, sps=sps, STATUS=STATUS, NAME_CHOICES=NAME_CHOICES,
                  error=error)


@app.post("/admin/c/{cid}")
def admin_decide(request: Request, cid: int, csrf: str = Form(""), action: str = Form(...),
                 final_sp: str = Form(""), final_name: str = Form(""), confirm_code: str = Form("")):
    u = need(request, "admin")
    check_csrf(request, csrf)
    with db() as con:
        c = con.execute("SELECT * FROM customers WHERE id=?", (cid,)).fetchone()
        if not c:
            raise HTTPException(404, "Not found. / Не найдено.")
        if action == "reopen":
            con.execute("UPDATE customers SET final_sp=NULL, final_name=NULL, approved_by=NULL, approved_at=NULL WHERE id=?", (cid,))
            log(con, u["username"], "reopen", cid, was_sp=c["final_sp"], was_name=c["final_name"])
            return RedirectResponse(f"/admin/c/{cid}", 303)
        final_sp, final_name = clean(final_sp, 50), clean(final_name)
        err = None
        if final_sp not in salespeople(con):
            err = "Choose the final salesperson."
        elif len(final_name) < 3:
            err = "Type the final name."
        elif c["code"] and c["code"].upper().replace(" ", "") not in final_name.upper().replace(" ", "") and confirm_code != "1":
            err = f"The final name does not contain the code {c['code']}. Tick the box to approve it anyway."
        else:
            dup = con.execute("SELECT code FROM customers WHERE lower(final_name)=lower(?) AND id<>?", (final_name, cid)).fetchone()
            if dup:
                err = f"Another approved customer ({dup['code'] or 'no code'}) already has this exact name."
        if err:
            return RedirectResponse(f"/admin/c/{cid}?error={err}", 303)
        con.execute("UPDATE customers SET final_sp=?, final_name=?, approved_by=?, approved_at=? WHERE id=?",
                    (final_sp, final_name, u["username"], now(), cid))
        log(con, u["username"], "approve", cid, final_sp=final_sp, final_name=final_name)
    return RedirectResponse(f"/admin?status=ready#c{cid}", 303)


def safe_cell(v):
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


@app.get("/admin/export.xlsx")
def export(request: Request):
    u = need(request, "admin")
    import openpyxl
    from openpyxl.styles import Font, PatternFill
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Approved changes"
    head = ["Code", "Odoo record ids", "Odoo name now", "Final name", "Odoo name changes?", "1C name now",
            "1C name changes?", "Salesperson now (Odoo)", "Final salesperson", "Salesperson changes?",
            "Approved by", "Approved at"]
    ws.append(head)
    ws2 = wb.create_sheet("Not approved yet")
    ws2.append(["Code", "Status", "Problems", "Odoo name", "1C name", "Salesperson now", "Answers"])
    with db() as con:
        cs = analyse(con)
        log(con, u["username"], "export")
    for c in cs:
        if c["status"] == "approved":
            ids = ", ".join(str(r["id"]) for r in c["odoo_records"])
            sp_now = ", ".join(c["current_sp"])
            ws.append([safe_cell(v) for v in [
                c["code"], ids, c["odoo_name"], c["final_name"], "YES" if c["odoo_name"] != c["final_name"] else "no",
                c["c1_name"] or "(not in 1C list)", "YES" if c["c1_name"] != c["final_name"] else "no", sp_now,
                c["final_sp"], "YES" if sp_now != c["final_sp"] else "no", c["approved_by"], c["approved_at"]]])
        else:
            ws2.append([safe_cell(v) for v in [
                c["code"], STATUS[c["status"]], "; ".join(c["problems"]), c["odoo_name"], c["c1_name"],
                ", ".join(c["current_sp"]),
                "; ".join(f"{a['sp']}: {a['is_mine']}" + (f" → {a['other_sp']}" if a["other_sp"] else "") for a in c["answers"])]])
    for w in (ws, ws2):
        for cell in w[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="1F3A5F")
        for col in w.columns:
            w.column_dimensions[col[0].column_letter].width = min(45, max(10, *(len(str(x.value or "")) for x in col)))
        w.freeze_panes = "A2"
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    name = f"customer-check-{dt.date.today()}.xlsx"
    return StreamingResponse(buf, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/admin/audit", response_class=HTMLResponse)
def audit(request: Request):
    need(request, "admin")
    with db() as con:
        rows = con.execute("SELECT a.*, c.code FROM audit a LEFT JOIN customers c ON c.id=a.customer_id "
                           "ORDER BY a.id DESC LIMIT 1000").fetchall()
    return render(request, "audit.html", rows=rows)


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    if exc.status_code == 303:
        return RedirectResponse(exc.headers["Location"], 303)
    return HTMLResponse(f"<!doctype html><meta name=viewport content='width=device-width'>"
                        f"<body style='font-family:system-ui;padding:2em'><h2>{exc.status_code}</h2>"
                        f"<p>{__import__('html').escape(str(exc.detail))}</p><p><a href='javascript:history.back()'>← Back / Назад</a></p>",
                        exc.status_code)
