from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from routers.msg_router import msg_router

app = FastAPI()

origins = [
    "http://localhost:5173" # à changer une fois docker setup
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

app.include_router(msg_router)


@app.get("/")
def read_root():
    return {"status": "FastAPI is running!"}