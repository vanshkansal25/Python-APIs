from wsgiref.simple_server import make_server
from pyramid.config import Configurator
from pyramid.response import Response
from pyramid.view import view_config
from pyramid.httpexceptions import HTTPUnauthorized, HTTPBadRequest
from passlib.context import CryptContext
import jwt
import uuid
import datetime
import json

# JWT Config
SECRET_KEY = "your-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Security Utils
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# In-memory databases
users_db = {}     # key = username
accounts = {}     # key = user_id


# Utility Functions
def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain, hashed):
    return pwd_context.verify(plain, hashed)

def create_token(data, expires_minutes=ACCESS_TOKEN_EXPIRE_MINUTES):
    payload = data.copy()
    payload['exp'] = datetime.datetime.utcnow() + datetime.timedelta(minutes=expires_minutes)
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def authenticate_token(request):
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPUnauthorized(json_body={"detail": "Token missing or invalid"})
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username or username not in users_db:
            raise HTTPUnauthorized(json_body={"detail": "Invalid token or user"})
        return users_db[username]
    except jwt.ExpiredSignatureError:
        raise HTTPUnauthorized(json_body={"detail": "Token expired"})
    except Exception:
        raise HTTPUnauthorized(json_body={"detail": "Invalid token"})


# 1. Signup
@view_config(route_name="signup", request_method="POST", renderer="json")
def signup(request):
    data = request.json_body
    username = data.get("username")
    password = data.get("password")

    if username in users_db:
        raise HTTPBadRequest(json_body={"detail": "Username already exists"})

    user_id = str(uuid.uuid4())
    users_db[username] = {
        "username": username,
        "hashed_password": get_password_hash(password),
        "id": user_id
    }
    accounts[user_id] = 0.0
    return {"message": "User created", "user_id": user_id}


# 2. Login
@view_config(route_name="login", request_method="POST", renderer="json")
def login(request):
    data = request.json_body
    username = data.get("username")
    password = data.get("password")

    user = users_db.get(username)
    if not user or not verify_password(password, user["hashed_password"]):
        raise HTTPUnauthorized(json_body={"detail": "Invalid username or password"})

    token = create_token({"sub": user["username"]})
    return {"access_token": token, "token_type": "bearer"}


# 3. Deposit
@view_config(route_name="deposit", request_method="POST", renderer="json")
def deposit(request):
    current_user = authenticate_token(request)
    data = request.json_body
    amount = data.get("amount", 0)

    if amount <= 0:
        raise HTTPBadRequest(json_body={"detail": "Amount must be positive"})

    accounts[current_user["id"]] += amount
    return {"message": "Deposited", "balance": accounts[current_user["id"]]}


# 4. Withdraw
@view_config(route_name="withdraw", request_method="POST", renderer="json")
def withdraw(request):
    current_user = authenticate_token(request)
    data = request.json_body
    amount = data.get("amount", 0)

    if amount <= 0:
        raise HTTPBadRequest(json_body={"detail": "Amount must be positive"})
    if amount > accounts[current_user["id"]]:
        raise HTTPBadRequest(json_body={"detail": "Insufficient balance"})

    accounts[current_user["id"]] -= amount
    return {"message": "Withdrawn", "balance": accounts[current_user["id"]]}


# 5. Balance
@view_config(route_name="balance", request_method="GET", renderer="json")
def balance(request):
    current_user = authenticate_token(request)
    return {"user_id": current_user["id"], "balance": accounts[current_user["id"]]}


if __name__ == "__main__":
    with Configurator() as config:
        config.add_route("signup", "/signup")
        config.add_route("login", "/login")
        config.add_route("deposit", "/deposit")
        config.add_route("withdraw", "/withdraw")
        config.add_route("balance", "/balance")
        config.scan()

        app = config.make_wsgi_app()
    server = make_server("127.0.0.1", 8000, app)
    print("Pyramid server running at http://127.0.0.1:8000")
    server.serve_forever()
