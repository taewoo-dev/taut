from fastapi import APIRouter
from fastapi.responses import HTMLResponse, Response

router = APIRouter(tags=["greetings"])


@router.get("/greeting", responses={200: {"description": "Greeting"}})
def greeting() -> dict[str, str]:
    """Return a greeting as JSON."""
    return {"message": "Hello"}


@router.get("/hello", response_class=HTMLResponse, responses={200: {"description": "HTML page"}})
def hello_page() -> Response:
    """Render a greeting."""
    return HTMLResponse("<p>Hello</p>")
