from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import jwt
import datetime
import uuid
from functools import wraps

app = Flask(__name__)

# JWT config
app.config['SECRET_KEY'] = '286a1e4985c0fe027d2b29179717f30a'
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# In-memory databases
users_db = {}  # key = username
accounts = {}  # key = user_id

# Utils
def create_token(data, expires_in=ACCESS_TOKEN_EXPIRE_MINUTES):
    payload = {
        **data,
        'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=expires_in)
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            auth_header = request.headers['Authorization']
            if auth_header.startswith("Bearer "):
                token = auth_header.split(" ")[1]
        if not token:
            return jsonify({"detail": "Token is missing"}), 401

        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            username = data['sub']
            if username not in users_db:
                return jsonify({"detail": "Invalid token or user"}), 401
            current_user = users_db[username]
        except jwt.ExpiredSignatureError:
            return jsonify({"detail": "Token expired"}), 401
        except Exception:
            return jsonify({"detail": "Invalid token"}), 401

        return f(current_user, *args, **kwargs)
    return decorated

# 1. Signup
@app.route('/signup', methods=['POST'])
def signup():
    data = request.json
    username = data.get('username')
    password = data.get('password')

    if username in users_db:
        return jsonify({"detail": "Username already exists"}), 400

    user_id = str(uuid.uuid4())
    users_db[username] = {
        "username": username,
        "hashed_password": generate_password_hash(password),
        "id": user_id
    }
    accounts[user_id] = 0.0
    return jsonify({"message": "User created", "user_id": user_id})

# 2. Login
@app.route('/login', methods=['POST'])
def login():
    data = request.form  # form-data (username & password)
    username = data.get('username')
    password = data.get('password')

    user = users_db.get(username)
    if not user or not check_password_hash(user["hashed_password"], password):
        return jsonify({"detail": "Invalid username or password"}), 401

    token = create_token({"sub": user["username"]})
    return jsonify({"access_token": token, "token_type": "bearer"})

# 3. Deposit
@app.route('/deposit', methods=['POST'])
@token_required
def deposit(current_user):
    data = request.json
    amount = data.get('amount', 0)
    if amount <= 0:
        return jsonify({"detail": "Amount must be positive"}), 400

    accounts[current_user["id"]] += amount
    return jsonify({"message": "Deposited", "balance": accounts[current_user["id"]]})

# 4. Withdraw
@app.route('/withdraw', methods=['POST'])
@token_required
def withdraw(current_user):
    data = request.json
    amount = data.get('amount', 0)
    if amount <= 0:
        return jsonify({"detail": "Amount must be positive"}), 400
    if amount > accounts[current_user["id"]]:
        return jsonify({"detail": "Insufficient balance"}), 400

    accounts[current_user["id"]] -= amount
    return jsonify({"message": "Withdrawn", "balance": accounts[current_user["id"]]})

# 5. Balance
@app.route('/balance', methods=['GET'])
@token_required
def balance(current_user):
    return jsonify({"user_id": current_user["id"], "balance": accounts[current_user["id"]]})


if __name__ == '__main__':
    app.run(debug=True)
