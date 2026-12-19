from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity
)
from dotenv import load_dotenv
import bcrypt
import json
import os
import random
import string
from datetime import date

from db import query

load_dotenv()

app = Flask(__name__)
CORS(app)

app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", "change_me")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = False
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB — allows large lease doc uploads
jwt = JWTManager(app)


@app.errorhandler(Exception)
def handle_exception(e):
    """Return JSON for any unhandled exception instead of crashing the worker."""
    import traceback
    traceback.print_exc()   # prints full traceback in your terminal
    return jsonify({"error": str(e)}), 500


@app.errorhandler(413)
def request_too_large(e):
    return jsonify({"error": "File too large. Maximum upload size is 50 MB."}), 413


# ─────────────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────────────

def make_token(user_id, role, name):
    """flask-jwt-extended 4.x requires identity to be a plain string."""
    identity = json.dumps({"id": user_id, "role": role, "name": name})
    return create_access_token(identity=identity)


def me():
    """Parse the JWT identity string back into a dict."""
    raw = get_jwt_identity()
    if isinstance(raw, dict):
        return raw          # backwards-compat for any old tokens
    return json.loads(raw)


def make_invite_code():
    chars = string.ascii_uppercase + string.digits
    return "INV-" + "".join(random.choices(chars, k=6))


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()


def check_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def add_notification(user_type: str, user_id: int, message: str):
    query(
        "INSERT INTO notifications (user_type, user_id, message) VALUES (%s, %s, %s)",
        (user_type, user_id, message)
    )


def err(msg, code=400):
    return jsonify({"error": msg}), code


def ok(data=None, **kwargs):
    payload = {"success": True}
    if data is not None:
        payload.update(data if isinstance(data, dict) else {"data": data})
    payload.update(kwargs)
    return jsonify(payload)


# ─────────────────────────────────────────────────────────────
#  AUTH — OWNER
# ─────────────────────────────────────────────────────────────

@app.route("/api/owner/register", methods=["POST"])
def owner_register():
    body         = request.get_json() or {}
    name         = body.get("name", "").strip()
    email        = body.get("email", "").strip().lower()
    phone_raw    = body.get("phone", "").strip()
    country_code = body.get("country_code", "").strip()
    password     = body.get("password", "")
    phone        = (country_code + phone_raw).strip() if phone_raw else ""

    if not name or not email or not password:
        return err("Name, email and password are required")
    if query("SELECT id FROM owners WHERE email=%s", (email,), fetchone=True):
        return err("Email already registered", 409)

    hashed = hash_password(password)
    new_id = query(
        "INSERT INTO owners (name, email, phone, password) VALUES (%s, %s, %s, %s)",
        (name, email, phone or None, hashed), lastrowid=True
    )
    token = make_token(new_id, "owner", name)
    return jsonify({
        "token": token,
        "user": {"id": new_id, "name": name, "email": email, "phone": phone, "role": "owner"}
    }), 201


@app.route("/api/owner/login", methods=["POST"])
def owner_login():
    body     = request.get_json() or {}
    email    = body.get("email", "").strip().lower()
    password = body.get("password", "")

    if not email or not password:
        return err("Email and password required")

    owner = query("SELECT * FROM owners WHERE email=%s", (email,), fetchone=True)
    if not owner or not check_password(password, owner["password"]):
        return err("Invalid credentials", 401)

    token = make_token(owner["id"], "owner", owner["name"])
    owner.pop("password", None)
    owner["role"] = "owner"
    return jsonify({"token": token, "user": owner})


# ─────────────────────────────────────────────────────────────
#  AUTH — TENANT
# ─────────────────────────────────────────────────────────────

@app.route("/api/tenant/register", methods=["POST"])
def tenant_register():
    body         = request.get_json() or {}
    name         = body.get("name", "").strip()
    email        = body.get("email", "").strip().lower()
    phone_raw    = body.get("phone", "").strip()
    country_code = body.get("country_code", "").strip()
    password     = body.get("password", "")
    phone        = (country_code + phone_raw).strip() if phone_raw else ""

    if not name or not email or not password:
        return err("Name, email and password are required")
    if query("SELECT id FROM tenants WHERE email=%s", (email,), fetchone=True):
        return err("Email already registered", 409)

    hashed      = hash_password(password)
    invite_code = make_invite_code()
    while query("SELECT id FROM tenants WHERE invite_code=%s", (invite_code,), fetchone=True):
        invite_code = make_invite_code()

    new_id = query(
        "INSERT INTO tenants (name, email, phone, password, invite_code) VALUES (%s,%s,%s,%s,%s)",
        (name, email, phone or None, hashed, invite_code), lastrowid=True
    )
    token = make_token(new_id, "tenant", name)
    return jsonify({
        "token": token,
        "user": {"id": new_id, "name": name, "email": email, "phone": phone,
                 "invite_code": invite_code, "role": "tenant"}
    }), 201


@app.route("/api/tenant/login", methods=["POST"])
def tenant_login():
    body     = request.get_json() or {}
    email    = body.get("email", "").strip().lower()
    password = body.get("password", "")

    if not email or not password:
        return err("Email and password required")

    tenant = query("SELECT * FROM tenants WHERE email=%s", (email,), fetchone=True)
    if not tenant or not check_password(password, tenant["password"]):
        return err("Invalid credentials", 401)

    token = make_token(tenant["id"], "tenant", tenant["name"])
    tenant.pop("password", None)
    tenant["role"] = "tenant"
    return jsonify({"token": token, "user": tenant})


# ─────────────────────────────────────────────────────────────
#  TENANT — PROFILE
# ─────────────────────────────────────────────────────────────

@app.route("/api/tenant/me", methods=["GET"])
@jwt_required()
def get_tenant_profile():
    user = me()
    if user["role"] != "tenant":
        return err("Forbidden", 403)
    row = query("SELECT id, name, email, phone, invite_code FROM tenants WHERE id=%s",
                (user["id"],), fetchone=True)
    if not row:
        return err("Not found", 404)
    return jsonify(row)


@app.route("/api/tenant/profile", methods=["PUT"])
@jwt_required()
def update_tenant_profile():
    user = me()
    if user["role"] != "tenant":
        return err("Forbidden", 403)
    body = request.get_json() or {}

    # Optional password change
    if body.get("new_password"):
        tenant = query("SELECT password FROM tenants WHERE id=%s", (user["id"],), fetchone=True)
        if not tenant or not check_password(body.get("current_password", ""), tenant["password"]):
            return err("Current password is incorrect", 401)
        if len(body["new_password"]) < 6:
            return err("New password must be at least 6 characters")
        new_hash = hash_password(body["new_password"])
        query("UPDATE tenants SET name=%s, phone=%s, password=%s WHERE id=%s",
              (body.get("name"), body.get("phone"), new_hash, user["id"]))
    else:
        query("UPDATE tenants SET name=%s, phone=%s WHERE id=%s",
              (body.get("name"), body.get("phone"), user["id"]))
    return ok()


# ─────────────────────────────────────────────────────────────
#  OWNER — PROFILE / PAYMENT DETAILS
# ─────────────────────────────────────────────────────────────

@app.route("/api/owner/me", methods=["GET"])
@jwt_required()
def get_owner_profile():
    user = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    row = query("SELECT id, name, email, phone, upi_id, bank_name, bank_acc, bank_ifsc FROM owners WHERE id=%s",
                (user["id"],), fetchone=True)
    if not row:
        return err("Not found", 404)
    return jsonify(row)


@app.route("/api/owner/profile", methods=["PUT"])
@jwt_required()
def update_owner_profile():
    user = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    body = request.get_json() or {}

    # Optional password change
    if body.get("new_password"):
        owner = query("SELECT password FROM owners WHERE id=%s", (user["id"],), fetchone=True)
        if not owner or not check_password(body.get("current_password", ""), owner["password"]):
            return err("Current password is incorrect", 401)
        if len(body["new_password"]) < 6:
            return err("New password must be at least 6 characters")
        new_hash = hash_password(body["new_password"])
        query("UPDATE owners SET name=%s, phone=%s, upi_id=%s, bank_name=%s, bank_acc=%s, bank_ifsc=%s, password=%s WHERE id=%s",
              (body.get("name"), body.get("phone"), body.get("upi_id"),
               body.get("bank_name"), body.get("bank_acc"), body.get("bank_ifsc"),
               new_hash, user["id"]))
    else:
        query("UPDATE owners SET name=%s, phone=%s, upi_id=%s, bank_name=%s, bank_acc=%s, bank_ifsc=%s WHERE id=%s",
              (body.get("name"), body.get("phone"), body.get("upi_id"),
               body.get("bank_name"), body.get("bank_acc"), body.get("bank_ifsc"), user["id"]))
    return ok()


# ─────────────────────────────────────────────────────────────
#  OWNER — PROPERTIES
# ─────────────────────────────────────────────────────────────

@app.route("/api/properties", methods=["GET"])
@jwt_required()
def get_properties():
    user = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    rows = query(
        "SELECT * FROM properties WHERE owner_id=%s ORDER BY created_at DESC",
        (user["id"],), fetchall=True
    )
    for r in rows:
        if r.get("created_at"):
            r["created_at"] = str(r["created_at"])
    return jsonify(rows)


@app.route("/api/properties", methods=["POST"])
@jwt_required()
def add_property():
    user        = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    body        = request.get_json() or {}
    flat_number = body.get("flat_number", "").strip()
    if not flat_number:
        return err("Flat number is required")
    new_id = query(
        "INSERT INTO properties (owner_id, flat_number, block_floor, description, total_units, address) VALUES (%s,%s,%s,%s,%s,%s)",
        (user["id"], flat_number, body.get("block_floor"), body.get("description"),
         body.get("total_units", 1), body.get("address")), lastrowid=True
    )
    return jsonify({"id": new_id, "message": "Property added"}), 201


@app.route("/api/properties/<int:prop_id>", methods=["PUT"])
@jwt_required()
def update_property(prop_id):
    user = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    body = request.get_json() or {}
    query(
        "UPDATE properties SET flat_number=%s, block_floor=%s, description=%s, total_units=%s, address=%s WHERE id=%s AND owner_id=%s",
        (body.get("flat_number"), body.get("block_floor"), body.get("description"),
         body.get("total_units", 1), body.get("address"), prop_id, user["id"])
    )
    return ok()


@app.route("/api/properties/<int:prop_id>", methods=["DELETE"])
@jwt_required()
def delete_property(prop_id):
    user = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    query("DELETE FROM properties WHERE id=%s AND owner_id=%s", (prop_id, user["id"]))
    return ok()


# ─────────────────────────────────────────────────────────────
#  OWNER — LINK TENANT
# ─────────────────────────────────────────────────────────────

@app.route("/api/owner/link-tenant", methods=["POST"])
@jwt_required()
def link_tenant():
    user = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    body        = request.get_json() or {}
    invite_code = body.get("invite_code", "").strip().upper()
    if not invite_code:
        return err("Invite code required")

    tenant = query("SELECT * FROM tenants WHERE invite_code=%s", (invite_code,), fetchone=True)
    if not tenant:
        return err("No tenant found with this invite code", 404)
    if tenant["owner_id"]:
        return err("Tenant is already linked to an owner", 409)

    query("UPDATE tenants SET owner_id=%s WHERE id=%s", (user["id"], tenant["id"]))
    add_notification("tenant", tenant["id"], "You have been linked to an owner. Welcome to PropEase!")
    return jsonify({
        "tenant": {
            "id": tenant["id"], "name": tenant["name"],
            "email": tenant["email"], "phone": tenant["phone"],
            "invite_code": tenant["invite_code"]
        }
    })


@app.route("/api/owner/tenants", methods=["GET"])
@jwt_required()
def get_owner_tenants():
    user = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    rows = query(
        "SELECT id, name, email, phone, invite_code FROM tenants WHERE owner_id=%s",
        (user["id"],), fetchall=True
    )
    return jsonify(rows)


# ─────────────────────────────────────────────────────────────
#  OWNER — LEASES
# ─────────────────────────────────────────────────────────────

@app.route("/api/leases", methods=["GET"])
@jwt_required()
def get_leases():
    user = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    rows = query("""
        SELECT l.*,
            t.name  AS tenant_name,
            t.email AS tenant_email,
            t.phone AS tenant_phone,
            t.invite_code,
            p.flat_number,
            p.block_floor,
            p.description AS flat_desc,
            p.address
        FROM leases l
        JOIN tenants    t ON t.id = l.tenant_id
        JOIN properties p ON p.id = l.property_id
        WHERE l.owner_id = %s
        ORDER BY l.created_at DESC
    """, (user["id"],), fetchall=True)
    for r in rows:
        for key in ("move_in_date", "last_paid_date", "created_at"):
            if r.get(key): r[key] = str(r[key])
        for key in ("rent_amount", "security_deposit"):
            if r.get(key) is not None: r[key] = float(r[key])
        r["deposit_paid"] = bool(r.get("deposit_paid"))
    return jsonify(rows)


@app.route("/api/leases", methods=["POST"])
@jwt_required()
def create_lease():
    user         = me()
    if user["role"] != "owner":
        return err("Forbidden", 403)
    body         = request.get_json() or {}
    tenant_id    = body.get("tenant_id")
    property_id  = body.get("property_id")
    rent_amount  = body.get("rent_amount")
    move_in_date = body.get("move_in_date")
    if not all([tenant_id, property_id, rent_amount, move_in_date]):
        return err("tenant_id, property_id, rent_amount and move_in_date are required")

    t = query("SELECT id, name FROM tenants WHERE id=%s AND owner_id=%s", (tenant_id, user["id"]), fetchone=True)
    if not t: return err("Tenant not linked to your account", 403)

    p = query("SELECT id, flat_number FROM properties WHERE id=%s AND owner_id=%s", (property_id, user["id"]), fetchone=True)
    if not p: return err("Property not found", 403)

    new_id = query("""
        INSERT INTO leases
          (owner_id, tenant_id, property_id, rent_amount, security_deposit,
           deposit_paid, move_in_date, rent_due_day, rent_status, lease_document, lease_doc_name)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
    """, (
        user["id"], tenant_id, property_id, rent_amount,
        body.get("security_deposit", 0), bool(body.get("deposit_paid", False)),
        move_in_date, body.get("rent_due_day", 5), body.get("rent_status", "unpaid"),
        body.get("lease_document") or None, body.get("lease_doc_name") or None
    ), lastrowid=True)

    add_notification("tenant", tenant_id,
        f"Your lease has been created. Flat: {p['flat_number']}. Rent: ₹{rent_amount}/month. Move-in: {move_in_date}"
        + (" A lease document has been attached." if body.get("lease_document") else ""))
    return jsonify({"id": new_id, "message": "Lease created"}), 201


@app.route("/api/leases/<int:lease_id>/document", methods=["PUT"])
@jwt_required()
def upload_lease_document(lease_id):
    user     = me()
    if user["role"] != "owner": return err("Forbidden", 403)
    body     = request.get_json() or {}
    doc_data = body.get("lease_document")
    doc_name = body.get("lease_doc_name", "lease_document")
    if not doc_data: return err("lease_document (base64) is required")
    lease = query("SELECT id FROM leases WHERE id=%s AND owner_id=%s", (lease_id, user["id"]), fetchone=True)
    if not lease: return err("Lease not found", 404)
    query("UPDATE leases SET lease_document=%s, lease_doc_name=%s WHERE id=%s", (doc_data, doc_name, lease_id))
    lf = query("SELECT tenant_id FROM leases WHERE id=%s", (lease_id,), fetchone=True)
    if lf: add_notification("tenant", lf["tenant_id"], "Your owner has uploaded a lease document.")
    return ok({"message": "Document uploaded"})


@app.route("/api/leases/<int:lease_id>/document", methods=["GET"])
@jwt_required()
def get_lease_document(lease_id):
    user  = me()
    lease = query("SELECT owner_id, tenant_id, lease_document, lease_doc_name FROM leases WHERE id=%s", (lease_id,), fetchone=True)
    if not lease: return err("Lease not found", 404)
    if user["role"] == "owner" and lease["owner_id"] != user["id"]: return err("Forbidden", 403)
    if user["role"] == "tenant" and lease["tenant_id"] != user["id"]: return err("Forbidden", 403)
    return jsonify({"lease_document": lease["lease_document"], "lease_doc_name": lease["lease_doc_name"]})


@app.route("/api/leases/<int:lease_id>/status", methods=["PUT"])
@jwt_required()
def update_rent_status(lease_id):
    user   = me()
    if user["role"] != "owner": return err("Forbidden", 403)
    body   = request.get_json() or {}
    status = body.get("status")
    if status not in ("paid", "unpaid"): return err("status must be 'paid' or 'unpaid'")
    last_paid = str(date.today()) if status == "paid" else None
    query("UPDATE leases SET rent_status=%s, last_paid_date=%s WHERE id=%s AND owner_id=%s",
          (status, last_paid, lease_id, user["id"]))
    lease = query("SELECT tenant_id, rent_amount FROM leases WHERE id=%s", (lease_id,), fetchone=True)
    if lease:
        msg = (f"Your rent of ₹{lease['rent_amount']} has been marked as PAID by the owner."
               if status == "paid" else f"Your rent of ₹{lease['rent_amount']} has been marked as UNPAID.")
        add_notification("tenant", lease["tenant_id"], msg)
    return ok()


@app.route("/api/leases/<int:lease_id>/deposit", methods=["PUT"])
@jwt_required()
def update_deposit(lease_id):
    user = me()
    if user["role"] != "owner": return err("Forbidden", 403)
    body = request.get_json() or {}
    query("UPDATE leases SET deposit_paid=%s WHERE id=%s AND owner_id=%s",
          (bool(body.get("deposit_paid")), lease_id, user["id"]))
    return ok()


@app.route("/api/leases/<int:lease_id>", methods=["DELETE"])
@jwt_required()
def delete_lease(lease_id):
    user = me()
    if user["role"] != "owner": return err("Forbidden", 403)
    query("DELETE FROM leases WHERE id=%s AND owner_id=%s", (lease_id, user["id"]))
    return ok()


# ─────────────────────────────────────────────────────────────
#  OWNER — LOG PAYMENT
# ─────────────────────────────────────────────────────────────

@app.route("/api/payments", methods=["POST"])
@jwt_required()
def log_payment():
    user = me()
    if user["role"] != "owner": return err("Forbidden", 403)
    body     = request.get_json() or {}
    lease_id = body.get("lease_id")
    amount   = body.get("amount")
    method   = body.get("method", "other")
    note     = body.get("note")
    query("INSERT INTO payments (lease_id, amount, method, note) VALUES (%s,%s,%s,%s)",
          (lease_id, amount, method, note))
    query("UPDATE leases SET rent_status='paid', last_paid_date=%s WHERE id=%s AND owner_id=%s",
          (str(date.today()), lease_id, user["id"]))
    return ok()


# ─────────────────────────────────────────────────────────────
#  TENANT — DASHBOARD
# ─────────────────────────────────────────────────────────────

@app.route("/api/tenant/dashboard", methods=["GET"])
@jwt_required()
def tenant_dashboard():
    user = me()
    if user["role"] != "tenant": return err("Forbidden", 403)

    lease = query("""
        SELECT l.*,
            p.flat_number, p.block_floor, p.description AS flat_desc, p.address,
            o.name AS owner_name, o.phone AS owner_phone,
            o.upi_id, o.bank_name, o.bank_acc, o.bank_ifsc
        FROM leases l
        JOIN properties p ON p.id = l.property_id
        JOIN owners     o ON o.id = l.owner_id
        WHERE l.tenant_id = %s AND l.active = 1
        ORDER BY l.created_at DESC
        LIMIT 1
    """, (user["id"],), fetchone=True)

    tenant = query("SELECT invite_code FROM tenants WHERE id=%s", (user["id"],), fetchone=True)

    if lease:
        for key in ("move_in_date", "last_paid_date", "created_at"):
            if lease.get(key): lease[key] = str(lease[key])
        for key in ("rent_amount", "security_deposit"):
            if lease.get(key) is not None: lease[key] = float(lease[key])
        lease["deposit_paid"] = bool(lease.get("deposit_paid"))

    return jsonify({
        "lease": lease,
        "invite_code": tenant["invite_code"] if tenant else None
    })


# ─────────────────────────────────────────────────────────────
#  TENANT — UPLOAD PAYMENT SCREENSHOT (mandatory)
# ─────────────────────────────────────────────────────────────

@app.route("/api/tenant/upload-screenshot", methods=["POST"])
@jwt_required()
def upload_payment_screenshot():
    user = me()
    if user["role"] != "tenant": return err("Forbidden", 403)

    body       = request.get_json() or {}
    lease_id   = body.get("lease_id")
    amount     = body.get("amount")
    method     = body.get("method", "upi")
    rent_month = body.get("rent_month", "")
    screenshot = body.get("screenshot", "")

    if not lease_id or not amount or not screenshot:
        return err("lease_id, amount and screenshot are required")

    lease = query("SELECT * FROM leases WHERE id=%s AND tenant_id=%s", (lease_id, user["id"]), fetchone=True)
    if not lease: return err("Lease not found", 404)

    query("UPDATE leases SET rent_status='paid', last_paid_date=%s WHERE id=%s", (str(date.today()), lease_id))
    pay_id = query(
        "INSERT INTO payments (lease_id, amount, method, note, screenshot, rent_month) VALUES (%s,%s,%s,%s,%s,%s)",
        (lease_id, amount, method, "Tenant payment with screenshot", screenshot, rent_month),
        lastrowid=True
    )
    add_notification("owner", lease["owner_id"],
        f"Tenant {user['name']} uploaded payment proof of ₹{amount} for {rent_month}. Please verify.")
    return ok({"payment_id": pay_id})


# ─────────────────────────────────────────────────────────────
#  NOTIFICATIONS
# ─────────────────────────────────────────────────────────────

@app.route("/api/notifications", methods=["GET"])
@jwt_required()
def get_notifications():
    user = me()
    rows = query("""
        SELECT * FROM notifications
        WHERE user_type=%s AND user_id=%s
        ORDER BY created_at DESC LIMIT 20
    """, (user["role"], user["id"]), fetchall=True)
    for r in rows:
        if r.get("created_at"): r["created_at"] = str(r["created_at"])
        r["is_read"] = bool(r.get("is_read"))
    return jsonify(rows)


@app.route("/api/notifications/read-all", methods=["PUT"])
@jwt_required()
def mark_all_read():
    user = me()
    query("UPDATE notifications SET is_read=1 WHERE user_type=%s AND user_id=%s",
          (user["role"], user["id"]))
    return ok()


# ─────────────────────────────────────────────────────────────
#  PAYMENT HISTORY
# ─────────────────────────────────────────────────────────────

@app.route("/api/payments/<int:lease_id>", methods=["GET"])
@jwt_required()
def get_payment_history(lease_id):
    user  = me()
    lease = query("SELECT owner_id, tenant_id FROM leases WHERE id=%s", (lease_id,), fetchone=True)
    if not lease: return err("Lease not found", 404)
    if user["role"] == "owner" and lease["owner_id"] != user["id"]: return err("Forbidden", 403)
    if user["role"] == "tenant" and lease["tenant_id"] != user["id"]: return err("Forbidden", 403)
    rows = query(
        "SELECT id, lease_id, amount, method, paid_at, note, screenshot, rent_month FROM payments WHERE lease_id=%s ORDER BY paid_at DESC",
        (lease_id,), fetchall=True
    )
    for r in rows:
        if r.get("paid_at"): r["paid_at"] = str(r["paid_at"])
        if r.get("amount") is not None: r["amount"] = float(r["amount"])
    return jsonify(rows)


# ─────────────────────────────────────────────────────────────
#  RUN
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    port = int(os.getenv("PORT", 3001))
    print(f"✅ PropEase API running on http://localhost:{port}")
    app.run(host="0.0.0.0", port=port, debug=True)
