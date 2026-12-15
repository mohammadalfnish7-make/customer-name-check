# Customer name & salesperson check

Small website where each salesperson confirms their customers and the correct name.
The admin reviews, approves a final name + salesperson per customer, and exports an Excel of approved changes.
**It never writes to Odoo or 1C.** Applying the approved names is a separate, later step.

## Login
Each person picks their name from the list and types their code (8 characters, `XXXX-XXXX`, case and spaces ignored).
5 wrong codes lock that name for 15 minutes. Codes are only stored hashed; the readable list is created once, outside this repo.

## Who sees what
- Salesperson: their own customers (Odoo salesperson) + customers with no salesperson + customers another salesperson said are theirs.
- Admin: everything, status per customer, progress per salesperson, history, Excel export.

## Statuses
Not answered → Ready to approve (one owner, one name) / Conflict (two owners, different names, name without code) / Nobody says mine → Approved.

## Safety
Passwords hashed (argon2), lockout 15 min after 5 wrong tries, CSRF on every form, sessions 8 h,
append-only history (database blocks edits/deletes), Excel export escapes formula cells, no data in git (`data/` ignored).

## Run on this computer (Docker Compose)
```
cp .env.example .env        # put a random SESSION_SECRET in it
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.local.yml exec -T app python tools/manage.py import-db < /path/to/check.db
docker compose -f docker-compose.yml -f docker-compose.local.yml restart app
```
Open http://localhost:8091 (port 8091 so it does not clash with other Karam apps on 3000/8000/8080).

## Deploy on Coolify
Same pattern as Dashboard and pricing-items: no host port, Coolify's proxy routes the domain.
1. New resource → Docker Compose → this repository, file `docker-compose.yml`.
2. Environment: `SESSION_SECRET` (64 random hex chars). Domain on service **app**, port **8000**, HTTPS on.
3. Also set `SEED_KEY` in Coolify. On the first start, when the database has no people yet, the site
   unlocks `seed/check.db.enc` (customers + people + hashed codes) and loads it. The log says
   `first load: loaded 191 customers and 13 people`. It never loads again after that, so answers are safe.
   Manual alternative: `docker exec -i <app container> python tools/manage.py import-db < check.db`.
4. Back up the volume `customer_check_data` (file `check.db`).
5. New code for one person (old code stops working): `python tools/manage.py reset-password <username>`
   (usernames: rustam, ruslan, baha, kamila, khamza, oktay, amjad, mk, abdullah, ali, ameer, junaid, admin).

## Build a new seed (only if customers change)
`python tools/build_seed.py <master_rows.json> <odoo_partners.json> seed.json`, then on an empty database
`python tools/manage.py load-seed seed.json` and `python tools/manage.py create-users > CODES-private.txt`.
