# PropEase

Property management app: Flask + MySQL backend with a single-page HTML frontend.

## Structure
```
backend/
  app.py            Flask API
  db.py             MySQL connection pool
  schema.sql        Database schema
  fix_columns.sql   Migration script
  requirements.txt  Python dependencies
  .env.example      Environment config template
frontend/
  index.html        Single-page app
```

## Setup
1. Start MySQL (e.g. XAMPP) and run `backend/schema.sql` (then `backend/fix_columns.sql` if needed).
2. `cd backend`
3. Copy `.env.example` to `.env` and set your values.
4. `pip install -r requirements.txt`
5. `python app.py` (default port 3001)
6. Open `frontend/index.html` in your browser.
