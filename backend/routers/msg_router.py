from fastapi import APIRouter, HTTPException
from services import msg_service
import logging


msg_router = APIRouter(prefix="/msg", tags=["msg"])


@msg_router.get("/hello")
def say_hello():
    try:
        return {"message": msg_service.hello()}
    except Exception as e:
        logging.error(e)
        raise HTTPException(status_code=500, detail="Internal Error")