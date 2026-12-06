from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from routers.msg_router import msg_router
from routers.pki_router import pki_router
from dao import Base, engine
from services.pki_service import initialize_signing_key


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    Base.metadata.create_all(bind=engine)
    initialize_signing_key()
    yield


app = FastAPI(lifespan=lifespan, root_path="/api")

origins = [
    "http://localhost"
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

app.include_router(msg_router)
app.include_router(pki_router)

@app.get("/")
def read_root():
    return {"status": "FastAPI is running!"}