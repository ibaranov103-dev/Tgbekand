from fastapi import (
    FastAPI,
    HTTPException,
)
from fastapi.responses import (
    FileResponse,
)
from pydantic import BaseModel

app = FastAPI()


@app.get("/")
async def index():
  return FileResponse("client.html")


class User(BaseModel):
  username: str
  password: str


users_db = {}


@app.post("/api/register")
async def register(user: User):
  if user.username in users_db:
    raise HTTPException(status_code=400, detail="User already exists")
  users_db[user.username] = user.password
  return {"message": "Регистрация успешна"}


@app.post("/api/login")
async def login(user: User):
  if (
      user.username not in users_db
      or users_db[user.username] != user.password
  ):
    raise HTTPException(status_code=401, detail="Неверные данные")
  return {"token": "fake-jwt-token"}
