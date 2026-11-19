import logging
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from dao import get_db
from services import pki_service

pki_router = APIRouter(prefix="/pki", tags=["pki"])

class RegisterKeyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    pub_key: str = Field(min_length=1)


@pki_router.post("/register")
def register_key(request: RegisterKeyRequest, db: Session = Depends(get_db)):
    try:
        pki_service.register_key(db, request.name, request.pub_key)
    except pki_service.InvalidPublicKeyError as error:
        logging.error(f"Invalid public key for user {request.name}: {error}")
        raise HTTPException(status_code=400, detail=str(error)) from error
    except Exception as error:
        logging.error(f"Error registering public key for user {request.name}: {error}")
        raise HTTPException(status_code=500, detail="Internal server error") from error
    return {"name": request.name}


@pki_router.get("/key/{name}")
def get_key(name: str, db: Session = Depends(get_db)):
    signed_key = pki_service.get_signed_key(db, name)
    if signed_key is None:
        raise HTTPException(status_code=404, detail="Public key not found")
    return signed_key


@pki_router.get("/users")
def list_users(db: Session = Depends(get_db)):
    return {"users": pki_service.list_users(db)}
