from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, redirect, session
import sqlite3
from collections import defaultdict
import os
from datetime import datetime
import secrets

app = Flask(__name__)
app.secret_key = 'secret123'

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'expenses.db')


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        email TEXT,
        password TEXT,
        reset_token TEXT
    )''')

    cur.execute('''CREATE TABLE IF NOT EXISTS expenses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT,
        amount REAL,
        category TEXT,
        date TEXT,
        user_id INTEGER
    )''')

    conn.commit()
    conn.close()


# 🔐 Register
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = generate_password_hash(request.form['password'])

        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        try:
            cur.execute(
                "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                (username, email, password)
            )
            conn.commit()
        except:
            return "User already exists"
        conn.close()

        return redirect('/login')

    return render_template('register.html')


# 🔐 Login
@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (username,))
        user = cur.fetchone()
        conn.close()

        if user and check_password_hash(user[3], password):
            session['user_id'] = user[0]
            session.pop('attempts', None)
            return redirect('/')
        else:
            session['attempts'] = session.get('attempts', 0) + 1
            error = "Invalid username or password"

            if session['attempts'] >= 4:
                return redirect('/request-reset')

    return render_template('login.html', error=error)


# 🚪 Logout
@app.route('/logout')
def logout():
    session.pop('user_id', None)
    return redirect('/login')


# 🔁 Request Reset
@app.route('/request-reset', methods=['GET', 'POST'])
def request_reset():
    message = None

    if request.method == 'POST':
        email = request.form['email']

        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE email=?", (email,))
        user = cur.fetchone()

        if user:
            token = secrets.token_urlsafe(32)

            cur.execute("UPDATE users SET reset_token=? WHERE email=?", (token, email))
            conn.commit()

            reset_link = f"http://127.0.0.1:5000/reset/{token}"
            print("🔐 RESET LINK:", reset_link)

            message = "Reset link generated. Check terminal."
        else:
            message = "Email not found"

        conn.close()

    return render_template('request_reset.html', message=message)


# 🔐 Reset Password
@app.route('/reset/<token>', methods=['GET', 'POST'])
def reset(token):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE reset_token=?", (token,))
    user = cur.fetchone()

    if not user:
        conn.close()
        return "Invalid or expired token"

    if request.method == 'POST':
        new_password = generate_password_hash(request.form['password'])

        cur.execute(
            "UPDATE users SET password=?, reset_token=NULL WHERE id=?",
            (new_password, user[0])
        )
        conn.commit()
        conn.close()

        return redirect('/login')

    conn.close()
    return render_template('reset.html')


# 🏠 Home
@app.route('/')
def index():
    if 'user_id' not in session:
        return redirect('/login')

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    search = request.args.get('search', '').lower()
    category = request.args.get('category', '').lower()

    query = "SELECT * FROM expenses WHERE user_id=?"
    params = [session['user_id']]

    if search:
        query += " AND LOWER(title) LIKE ?"
        params.append(f"%{search}%")

    if category:
        query += " AND LOWER(category) LIKE ?"
        params.append(f"%{category}%")

    query += " ORDER BY date DESC"

    cur.execute(query, params)
    data = cur.fetchall()
    conn.close()

    total = sum([row[2] for row in data])

    try:
        with open('budget.txt', 'r') as f:
            budget = float(f.read())
    except:
        budget = 0

    return render_template('index.html', expenses=data, total=total, budget=budget)


# ➕ Add
@app.route('/add', methods=['GET', 'POST'])
def add():
    if 'user_id' not in session:
        return redirect('/login')

    if request.method == 'POST':
        title = request.form['title']
        amount = request.form['amount']
        category = request.form['category']
        date = request.form['date']
        user_id = session['user_id']

        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO expenses (title, amount, category, date, user_id) VALUES (?, ?, ?, ?, ?)",
            (title, amount, category, date, user_id)
        )
        conn.commit()
        conn.close()

        return redirect('/')

    return render_template('add.html')


# ❌ Delete (secure)
@app.route('/delete/<int:id>')
def delete(id):
    if 'user_id' not in session:
        return redirect('/login')

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "DELETE FROM expenses WHERE id=? AND user_id=?",
        (id, session['user_id'])
    )
    conn.commit()
    conn.close()

    return redirect('/')


# ✏️ Edit (secure)
@app.route('/edit/<int:id>', methods=['GET', 'POST'])
def edit(id):
    if 'user_id' not in session:
        return redirect('/login')

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    if request.method == 'POST':
        title = request.form['title']
        amount = request.form['amount']
        category = request.form['category']
        date = request.form['date']

        cur.execute("""
            UPDATE expenses
            SET title=?, amount=?, category=?, date=?
            WHERE id=? AND user_id=?
        """, (title, amount, category, date, id, session['user_id']))

        conn.commit()
        conn.close()
        return redirect('/')

    cur.execute(
        "SELECT * FROM expenses WHERE id=? AND user_id=?",
        (id, session['user_id'])
    )
    expense = cur.fetchone()
    conn.close()

    if not expense:
        return "Unauthorized access"

    return render_template('edit.html', expense=expense)


# 📊 Analytics
@app.route('/analytics')
def analytics():
    if 'user_id' not in session:
        return redirect('/login')

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT category, amount, date FROM expenses WHERE user_id=?", (session['user_id'],))
    data = cur.fetchall()
    conn.close()

    category_totals = defaultdict(float)
    monthly_totals = defaultdict(float)
    total = 0

    for category, amount, date in data:
        category_totals[category] += amount
        total += amount
        monthly_totals[date[:7]] += amount

    total_expenses = len(data)
    average = total / total_expenses if total_expenses else 0
    top_category = max(category_totals, key=category_totals.get) if category_totals else "None"

    # 🔮 Prediction
    prediction = None
    current_month = datetime.now().strftime("%Y-%m")

    if current_month in monthly_totals:
        current_spent = monthly_totals[current_month]
        today = datetime.now().day
        if today > 0:
            prediction = (current_spent / today) * 30

    # 🧠 Insights
    insights = []

    if top_category != "None":
        insights.append(f"You spend most on {top_category}")

    if total > 5000:
        insights.append("⚠️ Your total spending is quite high")

    sorted_months = sorted(monthly_totals.keys())
    sorted_values = [monthly_totals[m] for m in sorted_months]

    if len(sorted_values) >= 2:
        if sorted_values[-1] > sorted_values[-2]:
            insights.append("📈 Spending increased compared to last month")
        else:
            insights.append("📉 Spending decreased compared to last month")

    return render_template('analytics.html',
                           total=total,
                           average=average,
                           top_category=top_category,
                           categories=list(category_totals.keys()),
                           amounts=list(category_totals.values()),
                           months=sorted_months,
                           monthly_amounts=sorted_values,
                           insights=insights,
                           prediction=prediction)


if __name__ == '__main__':
    init_db()
    app.run(debug=True)