import falcon
import json
import jwt
import uuid
import datetime
from passlib.context import CryptContext


Falconn = falcon.App()  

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

def authenticate_token(req):
    auth_header = req.get_header('Authorization')
    if not auth_header or not auth_header.startswith("Bearer "):
        raise falcon.HTTPUnauthorized(description="Token missing or invalid")
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username or username not in users_db:
            raise falcon.HTTPUnauthorized(description="Invalid token or user")
        return users_db[username]
    except jwt.ExpiredSignatureError:
        raise falcon.HTTPUnauthorized(description="Token expired")
    except Exception:
        raise falcon.HTTPUnauthorized(description="Invalid token")


# Resource classes
class SignupResource:
    def on_post(self, req, resp):
        data = req.media  # Changed from json.load(req.bounded_stream)
        username = data.get("username")
        password = data.get("password")

        if username in users_db:
            resp.status = falcon.HTTP_400
            resp.text = json.dumps({"detail": "Username already exists"})
            return

        user_id = str(uuid.uuid4())
        users_db[username] = {
            "username": username,
            "hashed_password": get_password_hash(password),
            "id": user_id
        }
        accounts[user_id] = 0.0

        resp.status = falcon.HTTP_201
        resp.text = json.dumps({"message": "User created", "user_id": user_id})


class LoginResource:
    def on_post(self, req, resp):
        data = req.media
        username = data.get("username")
        password = data.get("password")

        user = users_db.get(username)
        if not user or not verify_password(password, user["hashed_password"]):
            resp.status = falcon.HTTP_401
            resp.text = json.dumps({"detail": "Invalid username or password"})
            return

        token = create_token({"sub": user["username"]})
        resp.text = json.dumps({"access_token": token, "token_type": "bearer"})


class DepositResource:
    def on_post(self, req, resp):
        current_user = authenticate_token(req)
        data = req.media
        amount = data.get("amount", 0)

        if amount <= 0:
            resp.status = falcon.HTTP_400
            resp.text = json.dumps({"detail": "Amount must be positive"})
            return

        accounts[current_user["id"]] += amount
        resp.text = json.dumps({"message": "Deposited", "balance": accounts[current_user["id"]]})


class WithdrawResource:
    def on_post(self, req, resp):
        current_user = authenticate_token(req)
        data = req.media
        amount = data.get("amount", 0)

        if amount <= 0:
            resp.status = falcon.HTTP_400
            resp.text = json.dumps({"detail": "Amount must be positive"})
            return

        if amount > accounts[current_user["id"]]:
            resp.status = falcon.HTTP_400
            resp.text = json.dumps({"detail": "Insufficient balance"})
            return

        accounts[current_user["id"]] -= amount
        resp.text = json.dumps({"message": "Withdrawn", "balance": accounts[current_user["id"]]})


class BalanceResource:
    def on_get(self, req, resp):
        current_user = authenticate_token(req)
        resp.text = json.dumps({"user_id": current_user["id"], "balance": accounts[current_user["id"]]})


# Routing
Falconn.add_route("/signup", SignupResource())
Falconn.add_route("/login", LoginResource())
Falconn.add_route("/deposit", DepositResource())
Falconn.add_route("/withdraw", WithdrawResource())
Falconn.add_route("/balance", BalanceResource())
