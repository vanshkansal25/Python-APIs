import morepath
from passlib.context import CryptContext
import jwt
import uuid
import datetime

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
        return None, {"status": 401, "message": "Token missing or invalid"}
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if not username or username not in users_db:
            return None, {"status": 401, "message": "Invalid token or user"}
        return users_db[username], None
    except jwt.ExpiredSignatureError:
        return None, {"status": 401, "message": "Token expired"}
    except Exception:
        return None, {"status": 401, "message": "Invalid token"}


class App(morepath.App):
    pass


@App.json(path="/signup", request_method="POST")
def signup_view(request):
    data = request.json
    username = data.get("username")
    password = data.get("password")

    if username in users_db:
        request.response.status = 400
        return {"detail": "Username already exists"}

    user_id = str(uuid.uuid4())
    users_db[username] = {
        "username": username,
        "hashed_password": get_password_hash(password),
        "id": user_id
    }
    accounts[user_id] = 0.0
    return {"message": "User created", "user_id": user_id}


@App.json(path="/login", request_method="POST")
def login_view(request):
    data = request.json
    username = data.get("username")
    password = data.get("password")

    user = users_db.get(username)
    if not user or not verify_password(password, user["hashed_password"]):
        request.response.status = 401
        return {"detail": "Invalid username or password"}

    token = create_token({"sub": user["username"]})
    return {"access_token": token, "token_type": "bearer"}


@App.json(path="/deposit", request_method="POST")
def deposit_view(request):
    current_user, error = authenticate_token(request)
    if error:
        request.response.status = error["status"]
        return {"detail": error["message"]}

    data = request.json
    amount = data.get("amount", 0)
    if amount <= 0:
        request.response.status = 400
        return {"detail": "Amount must be positive"}

    accounts[current_user["id"]] += amount
    return {"message": "Deposited", "balance": accounts[current_user["id"]]}


@App.json(path="/withdraw", request_method="POST")
def withdraw_view(request):
    current_user, error = authenticate_token(request)
    if error:
        request.response.status = error["status"]
        return {"detail": error["message"]}

    data = request.json
    amount = data.get("amount", 0)
    if amount <= 0:
        request.response.status = 400
        return {"detail": "Amount must be positive"}
    if amount > accounts[current_user["id"]]:
        request.response.status = 400
        return {"detail": "Insufficient balance"}

    accounts[current_user["id"]] -= amount
    return {"message": "Withdrawn", "balance": accounts[current_user["id"]]}


@App.json(path="/balance", request_method="GET")
def balance_view(request):
    current_user, error = authenticate_token(request)
    if error:
        request.response.status = error["status"]
        return {"detail": error["message"]}

    return {"user_id": current_user["id"], "balance": accounts[current_user["id"]]}


if __name__ == "__main__":
    morepath.run(App())
