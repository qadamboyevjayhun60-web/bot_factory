import os
import logging
from aiohttp import web

log = logging.getLogger("botfactory")


async def _health(request):
    return web.Response(text="OK")


async def start_web_server(*args, **kwargs):
    app = web.Application()
    app.router.add_get("/", _health)
    app.router.add_get("/health", _health)
    runner = web.AppRunner(app)
    await runner.setup()
    port = int(os.environ.get("PORT", 10000))
    site = web.TCPSite(runner, "0.0.0.0", port)
    await site.start()
    log.info("Keep-alive server %s portda ishga tushdi", port)
    return runner


# eski nom bilan ham ishlashi uchun
start_keep_alive = start_web_server
