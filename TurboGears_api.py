from tg import TGController, expose, request, response, AppConfig
from tg import RestController
from wsgiref.simple_server import make_server
import jwt
import uuid
import datetime
from passlib.context import CryptContext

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

def authenticate_token():
    auth_header = request.headers.get("Authorization")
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


# Controller
class RootController(TGController):

    @expose('json')
    def signup(self, **kw):
        username = kw.get("username")
        password = kw.get("password")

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

    @expose('json')
    def login(self, **kw):
        username = kw.get("username")
        password = kw.get("password")

        user = users_db.get(username)
        if not user or not verify_password(password, user["hashed_password"]):
            response.status = 401
            return {"detail": "Invalid username or password"}

        token = create_token({"sub": user["username"]})
        return {"access_token": token, "token_type": "bearer"}

    @expose('json')
    def deposit(self, **kw):
        current_user = authenticate_token()
        if isinstance(current_user, dict) and "detail" in current_user:
            return current_user

        amount = float(kw.get("amount", 0))
        if amount <= 0:
            response.status = 400
            return {"detail": "Amount must be positive"}

        accounts[current_user["id"]] += amount
        return {"message": "Deposited", "balance": accounts[current_user["id"]]}

    @expose('json')
    def withdraw(self, **kw):
        current_user = authenticate_token()
        if isinstance(current_user, dict) and "detail" in current_user:
            return current_user

        amount = float(kw.get("amount", 0))
        if amount <= 0:
            response.status = 400
            return {"detail": "Amount must be positive"}
        if amount > accounts[current_user["id"]]:
            response.status = 400
            return {"detail": "Insufficient balance"}

        accounts[current_user["id"]] -= amount
        return {"message": "Withdrawn", "balance": accounts[current_user["id"]]}

    @expose('json')
    def balance(self):
        current_user = authenticate_token()
        if isinstance(current_user, dict) and "detail" in current_user:
            return current_user

        return {"user_id": current_user["id"], "balance": accounts[current_user["id"]]}


# App Configuration
config = AppConfig(minimal=True, root_controller=RootController())
application = config.make_wsgi_app()

if __name__ == "__main__":
    print("TurboGears server running at http://127.0.0.1:8080")
    make_server('127.0.0.1', 8080, application).serve_forever()
