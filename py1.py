from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import Optional
import bcrypt
import os

from db1 import get_db_connection, init_db


app = FastAPI()


# Create database tables when the program starts
@app.on_event("startup")
def start_program():
    init_db()


# Allow the HTML file to communicate with Python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


# -------------------------
# Data models
# -------------------------

class User(BaseModel):
    username: str
    password: str
    email: Optional[str] = ""


class Transaction(BaseModel):
    user_id: int
    type: str
    amount: float
    category: str
    payment_method: str
    date: str
    note: Optional[str] = ""


class EditTransaction(BaseModel):
    type: str
    amount: float
    category: str
    payment_method: str
    date: str
    note: Optional[str] = ""


class Budget(BaseModel):
    user_id: int
    category: str
    monthly_limit: float


# -------------------------
# Password functions
# -------------------------

def hash_password(password):
    password = password.encode("utf-8")
    return bcrypt.hashpw(
        password,
        bcrypt.gensalt()
    ).decode("utf-8")


def check_password(password, saved_password):

    password = password.encode("utf-8")
    saved_password = saved_password.encode("utf-8")

    return bcrypt.checkpw(
        password,
        saved_password
    )


# -------------------------
# Open the website
# -------------------------

@app.get("/")
def home():

    if os.path.exists("ht1.html"):
        return FileResponse("ht1.html")

    return {"message": "ht1.html not found"}


# -------------------------
# Register
# -------------------------

@app.post("/api/register")
def register(user: User):

    conn = get_db_connection()
    cursor = conn.cursor()

    username = user.username.strip().lower()

    cursor.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    )

    if cursor.fetchone():
        conn.close()
        raise HTTPException(
            status_code=400,
            detail="Username already taken."
        )

    password = hash_password(user.password)

    cursor.execute(
        """
        INSERT INTO users
        (username, email, password_hash)
        VALUES (?, ?, ?)
        """,
        (username, user.email, password)
    )

    conn.commit()

    user_id = cursor.lastrowid

    conn.close()

    return {
        "user_id": user_id,
        "username": username
    }


# -------------------------
# Login
# -------------------------

@app.post("/api/login")
def login(user: User):

    conn = get_db_connection()
    cursor = conn.cursor()

    username = user.username.strip().lower()

    cursor.execute(
        """
        SELECT id, username, password_hash
        FROM users
        WHERE username = ?
        """,
        (username,)
    )

    account = cursor.fetchone()

    conn.close()

    if account is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password."
        )

    correct_password = check_password(
        user.password,
        account["password_hash"]
    )

    if not correct_password:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password."
        )

    return {
        "user_id": account["id"],
        "username": account["username"]
    }


# -------------------------
# Get transactions
# -------------------------

@app.get("/api/transactions/{user_id}")
def get_transactions(user_id: int):

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT *
        FROM transactions
        WHERE user_id = ?
        ORDER BY date DESC
        """,
        (user_id,)
    )

    transactions = cursor.fetchall()

    conn.close()

    return [dict(row) for row in transactions]


# -------------------------
# Add transaction
# -------------------------

@app.post("/api/transactions")
def add_transaction(transaction: Transaction):

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO transactions
        (user_id, type, amount, category,
        payment_method, date, note)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            transaction.user_id,
            transaction.type,
            transaction.amount,
            transaction.category,
            transaction.payment_method,
            transaction.date,
            transaction.note
        )
    )

    conn.commit()

    new_id = cursor.lastrowid

    conn.close()

    return {
        "message": "Transaction added",
        "id": new_id
    }


# -------------------------
# Edit transaction
# -------------------------

@app.put("/api/transactions/{transaction_id}")
def edit_transaction(
    transaction_id: int,
    transaction: EditTransaction
):

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        UPDATE transactions
        SET type = ?,
            amount = ?,
            category = ?,
            payment_method = ?,
            date = ?,
            note = ?
        WHERE id = ?
        """,
        (
            transaction.type,
            transaction.amount,
            transaction.category,
            transaction.payment_method,
            transaction.date,
            transaction.note,
            transaction_id
        )
    )

    conn.commit()
    conn.close()

    return {
        "message": "Transaction updated"
    }


# -------------------------
# Delete transaction
# -------------------------

@app.delete("/api/transactions/{transaction_id}")
def delete_transaction(transaction_id: int):

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM transactions WHERE id = ?",
        (transaction_id,)
    )

    conn.commit()
    conn.close()

    return {
        "message": "Transaction deleted"
    }


# -------------------------
# Get budgets
# -------------------------

@app.get("/api/budgets/{user_id}")
def get_budgets(user_id: int):

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT category, monthly_limit
        FROM category_budgets
        WHERE user_id = ?
        """,
        (user_id,)
    )

    budgets = cursor.fetchall()

    conn.close()

    result = {}

    for budget in budgets:
        result[budget["category"]] = budget["monthly_limit"]

    return result


# -------------------------
# Add or update budget
# -------------------------

@app.post("/api/budgets")
def set_budget(budget: Budget):

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id
        FROM category_budgets
        WHERE user_id = ?
        AND category = ?
        """,
        (budget.user_id, budget.category)
    )

    existing = cursor.fetchone()

    if existing:

        cursor.execute(
            """
            UPDATE category_budgets
            SET monthly_limit = ?
            WHERE id = ?
            """,
            (
                budget.monthly_limit,
                existing["id"]
            )
        )

    else:

        cursor.execute(
            """
            INSERT INTO category_budgets
            (user_id, category, monthly_limit)
            VALUES (?, ?, ?)
            """,
            (
                budget.user_id,
                budget.category,
                budget.monthly_limit
            )
        )

    conn.commit()
    conn.close()

    return {
        "message": "Budget updated"
    }