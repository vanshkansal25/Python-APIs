from bottle import Bottle, request, response, run
import json
import jwt
import uuid
import datetime
from passlib.context import CryptContext

# App setup
app = Bottle()

# JWT config
SECRET_KEY = "your-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Security utils
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# In-memory databases
users_db = {}    # key = username
accounts = {}    # key = user_id


# Utility functions
def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain, hashed):
    return pwd_context.verify(plain, hashed)

def create_token(data, expires_minutes=ACCESS_TOKEN_EXPIRE_MINUTES):
    payload = data.copy()
    payload['exp'] = datetime.datetime.utcnow() + datetime.timedelta(minutes=expires_minutes)
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def authenticate_token():
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith("Bearer "):
        response.status = 401
        return {"detail": "Token missing or invalid"}
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username or username not in users_db:
            response.status = 401
            return {"detail": "Invalid token or user"}
        return users_db[username]
    except jwt.ExpiredSignatureError:
        response.status = 401
        return {"detail": "Token expired"}
    except Exception:
        response.status = 401
        return {"detail": "Invalid token"}


# 1. Signup
@app.post("/signup")
def signup():
    data = request.json
    username = data.get("username")
    password = data.get("password")

    if username in users_db:
        response.status = 400
        return {"detail": "Username already exists"}

    user_id = str(uuid.uuid4())
    users_db[username] = {
        "username": username,
        "hashed_password": get_password_hash(password),
        "id": user_id
    }
    accounts[user_id] = 0.0
    return {"message": "User created", "user_id": user_id}


# 2. Login
@app.post("/login")
def login():
    data = request.forms  # Accepts form data
    username = data.get("username")
    password = data.get("password")

    user = users_db.get(username)
    if not user or not verify_password(password, user["hashed_password"]):
        response.status = 401
        return {"detail": "Invalid username or password"}

    token = create_token({"sub": user["username"]})
    return {"access_token": token, "token_type": "bearer"}


# 3. Deposit
@app.post("/deposit")
def deposit():
    current_user = authenticate_token()
    if isinstance(current_user, dict) and "detail" in current_user:
        return current_user  # Error response

    data = request.json
    amount = data.get("amount", 0)
    if amount <= 0:
        response.status = 400
        return {"detail": "Amount must be positive"}

    accounts[current_user["id"]] += amount
    return {"message": "Deposited", "balance": accounts[current_user["id"]]}


# 4. Withdraw
@app.post("/withdraw")
def withdraw():
    current_user = authenticate_token()
    if isinstance(current_user, dict) and "detail" in current_user:
        return current_user

    data = request.json
    amount = data.get("amount", 0)
    if amount <= 0:
        response.status = 400
        return {"detail": "Amount must be positive"}
    if amount > accounts[current_user["id"]]:
        response.status = 400
        return {"detail": "Insufficient balance"}

    accounts[current_user["id"]] -= amount
    return {"message": "Withdrawn", "balance": accounts[current_user["id"]]}


# 5. Balance
@app.get("/balance")
def balance():
    current_user = authenticate_token()
    if isinstance(current_user, dict) and "detail" in current_user:
        return current_user

    return {"user_id": current_user["id"], "balance": accounts[current_user["id"]]}


# Run the Bottle server
if __name__ == "__main__":
    run(app, host="127.0.0.1", port=8000, debug=True)
