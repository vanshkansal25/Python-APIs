from sanic import Sanic, response
from sanic.request import Request
from passlib.context import CryptContext
import jwt
import uuid
import datetime

# App setup
app = Sanic("BankAPI")

# JWT config
SECRET_KEY = "your-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Security utils
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# In-memory databases
users_db = {}     # key = username
accounts = {}     # key = user_id


# Utils
def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain, hashed):
    return pwd_context.verify(plain, hashed)

def create_token(data, expires_minutes=ACCESS_TOKEN_EXPIRE_MINUTES):
    payload = data.copy()
    payload['exp'] = datetime.datetime.utcnow() + datetime.timedelta(minutes=expires_minutes)
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def authenticate_token(request: Request):
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return None, response.json({"detail": "Token missing or invalid"}, status=401)
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username or username not in users_db:
            return None, response.json({"detail": "Invalid token or user"}, status=401)
        return users_db[username], None
    except jwt.ExpiredSignatureError:
        return None, response.json({"detail": "Token expired"}, status=401)
    except Exception:
        return None, response.json({"detail": "Invalid token"}, status=401)


# 1. Signup
@app.post("/signup")
async def signup(request: Request):
    data = request.json
    username = data.get("username")
    password = data.get("password")

    if username in users_db:
        return response.json({"detail": "Username already exists"}, status=400)

    user_id = str(uuid.uuid4())
    users_db[username] = {
        "username": username,
        "hashed_password": get_password_hash(password),
        "id": user_id
    }
    accounts[user_id] = 0.0
    return response.json({"message": "User created", "user_id": user_id})


# 2. Login
@app.post("/login")
async def login(request: Request):
    data = request.json
    username = data.get("username")
    password = data.get("password")

    user = users_db.get(username)
    if not user or not verify_password(password, user["hashed_password"]):
        return response.json({"detail": "Invalid username or password"}, status=401)

    token = create_token({"sub": user["username"]})
    return response.json({"access_token": token, "token_type": "bearer"})


# 3. Deposit
@app.post("/deposit")
async def deposit(request: Request):
    current_user, error = authenticate_token(request)
    if error: return error

    data = request.json
    amount = data.get("amount", 0)
    if amount <= 0:
        return response.json({"detail": "Amount must be positive"}, status=400)

    accounts[current_user["id"]] += amount
    return response.json({"message": "Deposited", "balance": accounts[current_user["id"]]})


# 4. Withdraw
@app.post("/withdraw")
async def withdraw(request: Request):
    current_user, error = authenticate_token(request)
    if error: return error

    data = request.json
    amount = data.get("amount", 0)
    if amount <= 0:
        return response.json({"detail": "Amount must be positive"}, status=400)
    if amount > accounts[current_user["id"]]:
        return response.json({"detail": "Insufficient balance"}, status=400)

    accounts[current_user["id"]] -= amount
    return response.json({"message": "Withdrawn", "balance": accounts[current_user["id"]]})


# 5. Balance
@app.get("/balance")
async def balance(request: Request):
    current_user, error = authenticate_token(request)
    if error: return error

    return response.json({"user_id": current_user["id"], "balance": accounts[current_user["id"]]})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=True)
