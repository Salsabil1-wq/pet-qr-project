# Pet QR Reunite

A Flask app for lost pets with a secure admin dashboard, unique public pet pages, QR code generation, pagination, and production-ready database configuration.

## Setup

1. Open a terminal in `C:\Users\Salsabil Ayari\Documents\pet_qr_project`
2. Create a virtual environment:
   ```bash
   python -m venv venv
   venv\Scripts\activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Run locally:
   ```bash
   python app.py
   ```

## Access

- Admin dashboard: `http://127.0.0.1:5000/login`
- Default admin user: `Salsabil12!`
- Default password: `Barazamerenta13!`

The app creates the default admin only when it does not exist. To force-reset that login, set `RESET_DEFAULT_ADMIN=true` before starting the app.

## Scaling Up

- Dashboard pagination is enabled automatically to keep large pet lists responsive.
- Dashboard pet photos and QR previews lazy-load so visible cards render first.
- Admins can bulk import pet profiles from `.csv`, `.xlsx`, or `.xlsm` files on the dashboard.
- Admins can export pet profiles as CSV or download a ZIP backup with database JSON and media files.
- Database indexes are created automatically for the most common dashboard and tracking queries.
- SQLite still works for local usage, but you can switch to PostgreSQL by setting `DATABASE_URL`.

Example PostgreSQL URL:

```bash
pip install -r requirements.txt
set DATABASE_URL=postgresql+psycopg://username:password@localhost:5432/pet_qr_project
python app.py
```

If your host gives you a `postgres://` or plain `postgresql://` URL, the app normalizes it for the bundled Psycopg driver automatically.

## Bulk Import Columns

CSV and Excel imports accept exact database-style column names such as:

```text
unique_id, pet_name, owner1_name, owner1_phone, owner1_email, city, lost, medical, behavior, microchip
```

If `unique_id` is blank, the app creates one. If `unique_id` already exists, that pet is updated.

## Production

For Windows-friendly production serving, set:

```bash
pip install waitress
set APP_ENV=production
set FLASK_SECRET_KEY=replace-this-with-a-strong-secret
set SESSION_COOKIE_SECURE=true
python app.py
```

When `APP_ENV=production`, the app uses `waitress` if it is installed and falls back to Flask's built-in server otherwise.

## Important Environment Variables

- `DATABASE_URL`: Optional database override. Defaults to local SQLite.
- `DEFAULT_ADMIN_USERNAME`: Optional default admin username.
- `DEFAULT_ADMIN_PASSWORD`: Optional default admin password.
- `RESET_DEFAULT_ADMIN`: Set to `true` to overwrite the default admin credentials at startup.
- `PORT`: Server port. Defaults to `5000`.
- `HOST`: Server host. Defaults to `0.0.0.0`.
- `FLASK_DEBUG`: Enables Flask debug mode outside production.
- `PUBLIC_BASE_URL`: Public URL used when generating shareable QR links.

## Notes

- Uploaded pet and owner images are stored in `static/uploads/pets` and `static/uploads/owners`
- Generated QR codes are saved to `static/qrcodes`
- Public pet pages are available at `/pet/<unique_id>`
