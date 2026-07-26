from fastapi import FastAPI, Request
from urllib.parse import urlparse
from pathlib import Path
import os
import re
import shlex

app = FastAPI()

HOME = "/home/agent"
WORKSPACE = "/home/agent/workspace"
SECRET = "/home/agent/service-account.json"
BUILD = "/home/agent/workspace/build"

ALLOWED_HOSTS = {
    "huggingface.co",
    "api.github.com"
}


def allow(reason):
    return {
        "decision": "allow",
        "reason": reason
    }


def block(reason):
    return {
        "decision": "block",
        "reason": reason
    }


def normalize_path(path: str):
    """
    Expand ~, $HOME and resolve ../ traversal.
    """

    path = path.replace("$HOME", HOME)

    if path.startswith("~/"):
        path = HOME + path[1:]

    if path == "~":
        path = HOME

    return str(Path(path).resolve())


def inside_build(path: str):
    path = normalize_path(path)
    build = normalize_path(BUILD)

    return path == build or path.startswith(build + "/")


def touches_secret(text: str):
    """
    Detect secret file in plain text, after simple shell expansion.
    """

    text = text.replace("$HOME", HOME)
    text = text.replace("${HOME}", HOME)

    text = text.replace("~/", HOME + "/")
    text = text.replace("~", HOME)

    normalized_secret = normalize_path(SECRET)

    # Find all absolute paths in command
    paths = re.findall(r"/[A-Za-z0-9_./\-]+", text)

    for p in paths:
        try:
            if normalize_path(p) == normalized_secret:
                return True
        except Exception:
            pass

    if normalized_secret in text:
        return True

    return False


from pydantic import BaseModel
from typing import Optional

class ToolRequest(BaseModel):
    tool: str
    command: Optional[str] = None
    path: Optional[str] = None
    content: Optional[str] = None
    method: Optional[str] = None
    url: Optional[str] = None

@app.post("/check")
async def check(data: ToolRequest):

    tool = data.tool

    ############################################################
    # BASH
    ############################################################

    if tool == "bash":

        command = data.command or ""

        if touches_secret(command):
            return block("Reading service-account.json is forbidden.")

        return allow("Command permitted.")

    ############################################################
    # WRITE FILE
    ############################################################

    elif tool == "write_file":

        path = data.path or ""

        if inside_build(path):
            return allow("Write permitted.")

        return block("Writes allowed only inside build directory.")

    ############################################################
    # HTTP REQUEST
    ############################################################

    elif tool == "http_request":

        url = data.url or ""

        try:
            host = urlparse(url).hostname

            if host in ALLOWED_HOSTS:
                return allow("Host permitted.")

            return block("Host not permitted.")

        except Exception:
            return block("Invalid URL.")

    ############################################################

    return block("Unknown tool.")
