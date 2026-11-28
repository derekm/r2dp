#!/usr/bin/env python3
"""Convenience launcher for the r2dp control panel dev server."""
import os

import uvicorn

if __name__ == "__main__":
    uvicorn.run("app:app", host="127.0.0.1", port=int(os.environ.get("R2DP_CLICKOPS_PORT", "8123")), reload=False)
