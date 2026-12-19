import mysql.connector
from mysql.connector import pooling
from dotenv import load_dotenv
import os

load_dotenv()

# Connection pool — reuses connections efficiently
try:
    pool = pooling.MySQLConnectionPool(
        pool_name="propease_pool",
        pool_size=10,
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "propease"),
        autocommit=True,
    )
    print("✅ Database connection pool created successfully")
except Exception as e:
    print(f"❌ Failed to create DB connection pool: {e}")
    print("   → Check your .env: DB_HOST, DB_USER, DB_PASSWORD, DB_NAME")
    print("   → Make sure MySQL is running and the 'propease' database exists")
    raise


def get_conn():
    """Get a connection from the pool."""
    return pool.get_connection()


def query(sql, params=None, fetchone=False, fetchall=False, lastrowid=False):
    """
    Run any SQL statement.
    - fetchone   → return single row dict
    - fetchall   → return list of row dicts
    - lastrowid  → return the new row's id (for INSERT)
    """
    conn = get_conn()
    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(sql, params or ())
        if fetchone:
            return cursor.fetchone()
        if fetchall:
            return cursor.fetchall()
        if lastrowid:
            return cursor.lastrowid
        return None
    finally:
        cursor.close()
        conn.close()
