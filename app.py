"""Recipe Box API — BE104 course skeleton.

A working Flask + SQLite CRUD API for recipes. It stores data perfectly —
and it trusts everyone. There is no authentication and no authorization yet.
That is the point: you will add both, lesson by lesson, in Units 2 and 3.
"""

import sqlite3
import os
import jwt

from flask import Flask, g, jsonify, request
from security import hash_password, check_password_hash
from dotenv import load_dotenv
from datetime import datetime, timedelta


DATABASE = "recipes.db"

app = Flask(__name__)

load_dotenv()
JWT_SECRET = os.getenv("JWT_SECRET")

def migrate_db(db):
    try:
        db.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
        db.commit()
    except sqlite3.OperationalError as e:
        # If the column already exists, ignore; otherwise, re-raise
        if "duplicate column name: role" not in str(e) and "duplicate column name role" not in str(e):
            raise


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        migrate_db(g.db)
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
    }


@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})


@app.get("/recipes")
def list_recipes():
    rows = get_db().execute("SELECT * FROM recipes ORDER BY id").fetchall()
    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
def get_recipe(recipe_id):
    row = get_db().execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    return jsonify(recipe_to_dict(row))


@app.post("/recipes")
def create_recipe():
    #1. Read the Authorization header (or "" if it's missing)
    auth_header = request.headers.get("Authorization", "")

    #2. Check if its starts with "Bearer "
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "missing or invalid token"}), 401

    #3. Pull out the token part (everything after "Bearer ")
    token = auth_header[len("Bearer "):].strip()

    #4. Verify the JWT with jwt.decode
    try:
        decoded = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "token expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "invalid token"}), 401

    # If we get here, token is valid
    user_id = decoded.get("sub")


    data = request.get_json(silent=True)
    if not data or not data.get("title") or not data.get("ingredients"):
        return jsonify({"error": "title and ingredients are required"}), 400
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO recipes (title, ingredients, instructions, is_public, owner_id)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                data["title"],
                data["ingredients"],
                data.get("instructions", ""),
                1 if data.get("is_public", True) else 0,
                user_id
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (cur.lastrowid,)
    ).fetchone()
    return jsonify(recipe_to_dict(row)), 201


@app.patch("/recipes/<int:recipe_id>")
def update_recipe(recipe_id):
    # 1. Auth
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "missing or invalid token"}), 401

    token = auth_header[len("Bearer "):].strip()
    try:
        decoded = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "token expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "invalid token"}), 401

    user_id = int(decoded.get("sub"))
    role = decoded.get("role", "user")  # default just in case

    # 2. Load recipe and enforce ownership OR admin
    db = get_db()
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404

    is_owner = row["owner_id"] == user_id
    is_admin = role == "admin"

    if not (is_owner or is_admin):
        return jsonify({"error": "forbidden: you cannot modify this recipe"}), 403

    # 3. Validate body and build update
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "a JSON body is required"}), 400

    fields, values = [], []
    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])
    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)
    if not fields:
        return jsonify({"error": "nothing to update"}), 400

    values.append(recipe_id)

    # 4. Perform update
    try:
        cur = db.execute(
            f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?", values
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409

    # we already know the recipe exists from earlier, so cur.rowcount == 0 shouldn't happen now
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    return jsonify(recipe_to_dict(row))


@app.delete("/recipes/<int:recipe_id>")
@app.delete("/recipes/<int:recipe_id>")
def delete_recipe(recipe_id):
    # 1. Auth (same as before)
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "missing or invalid token"}), 401

    token = auth_header[len("Bearer "):].strip()
    try:
        decoded = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "token expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "invalid token"}), 401

    user_id = int(decoded.get("sub"))
    role = decoded.get("role", "user")

    # 2. Load recipe and enforce ownership OR admin
    db = get_db()
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404

    is_owner = row["owner_id"] == user_id
    is_admin = role == "admin"

    if not (is_owner or is_admin):
        return jsonify({"error": "forbidden: you cannot delete this recipe"}), 403

    # 3. Perform delete
    db.execute("DELETE FROM recipes WHERE id = ?", (recipe_id,))
    db.commit()
    return "", 204

@app.post("/register")
def register():
    data = request.get_json() or {}

    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip()
    password = (data.get("password")or "").strip()

    if not username or not email or not password:
        return jsonify({"error": "username, email, and password are required"}), 400    
    
    password_hash = hash_password(password)
    
    db = get_db()

    try:
        cur = db.execute(
            """
            INSERT INTO users (username, email, password_hash)
            VALUES (?, ?, ?)
            """,
            (username, email, password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "username or email already exists"}), 409

    user_id = cur.lastrowid

    return jsonify({
        "id": user_id,
        "username": username,
        "email": email,
    }), 201

@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}

    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    #if either field is issing, treat it as invalid credentials
    if not username or not password:
        return jsonify({"error": "invalid credentials"}), 401

    db = get_db()
    user = db.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
    ).fetchone()

    # generic failure: user not found OR wrong password
    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "invalid credentials"}), 401

    # Success: user is authenticated, now issue a signed JWT
    payload = {
    "sub": str(user["id"]),  # subject must be a string
    "role": user["role"],    # carry role into the token
    "exp": datetime.utcnow() + timedelta(minutes=5),
    }

    token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")

    return jsonify({"token": token})
    
    

if __name__ == "__main__":
    app.run(debug=True)
