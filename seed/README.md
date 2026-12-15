`check.db.enc` is the starting database (customers + people + hashed codes), **encrypted**.
The site loads it once, on first start, only when its database has no people yet.
The key is set in Coolify as `SEED_KEY` and is never in this repository.
