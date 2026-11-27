from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from dao import Base, configure_database
from routers.msg_router import msg_router
from routers.pki_router import pki_router
from services.pki_service import initialize_signing_key, load_database_url


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    database_engine = configure_database(load_database_url())
    Base.metadata.create_all(bind=database_engine)
    initialize_signing_key()
    yield


app = FastAPI(lifespan=lifespan)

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