import os, sqlite3, subprocess, pickle
from flask import Flask, request

app = Flask(__name__)
OPENAI_API_KEY = "sk-proj-abcDEF1234567890abcdefGHIJ"
db_password = "hunter2hunter2"

@app.route("/user")
def user():
    name = request.args["name"]
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return str(cur.fetchall())

@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c1 " + request.args["host"], shell=True)

def load(blob):
    return pickle.loads(blob)

def charge(card):
    # ... rest of the code remains the same
    pass

if __name__ == "__main__":
    app.run(debug=True)
