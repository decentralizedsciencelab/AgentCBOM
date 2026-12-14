"""Layer-4 relay used by the real-framework-agent experiment (experiments/run_realagent.py).

Two uses, both plain TCP byte forwarding (no TLS termination, nothing is parsed or altered):

  public   one listener per public host on a testbed loopback address (127.0.3.x:443). The agent keeps its
           testbed source address and reaches the real public server through the relay, as it would through
           a NAT gateway: the TLS handshake, the certificate check and the key exchange are end to end between
           the agent and the public server. The relay logs when each connection was accepted and closed
           (pubgt/relay.jsonl); that log is ground truth for connection instances, read only by
           experiments/realagent_public_gt.py and never by the correlator.
  forward  one listener that forwards to a fixed host:port (the model server on the container host).

  httpforward  like forward, but HTTP/1.1-aware in the request direction: it adds `Authorization: Bearer <key>` to
           every request, the key taken from the environment variable BACKEND_AUTH_KEY of this process only. It is
           the model gateway's upstream leg: the provider credential lives on the gateway side and never in the
           agent. The key is never logged or written anywhere.

Usage: pubrelay.py public <json {host: {"listen": ip, "upstream": [ip, ...]}}>
       pubrelay.py forward <listen_ip:port> <host:port>
       pubrelay.py httpforward <listen_ip:port> <host:port>
"""
import asyncio
import json
import os
import sys
import time

RUN_DIR = os.environ.get("RUN_DIR", "/tmp/agentcbom-run")


async def pipe(r, w):
    try:
        while True:
            data = await r.read(65536)
            if not data:
                break
            w.write(data)
            await w.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            w.close()
        except Exception:  # noqa: BLE001
            pass


async def serve(listen_ip, port, upstreams, uport, host=None, log=None):
    async def handle(reader, writer):
        peer, local = writer.get_extra_info("peername"), writer.get_extra_info("sockname")
        cid = f"{peer[0]}:{peer[1]}->{local[0]}:{local[1]}"
        t = time.time()
        ur = uw = None
        for ip in upstreams:
            try:
                ur, uw = await asyncio.wait_for(asyncio.open_connection(ip, uport), 10)
                break
            except (OSError, asyncio.TimeoutError):
                continue
        if log:
            log.write(json.dumps({"ev": "conn", "host": host, "conn": cid, "t": t, "upstream_ip": ip if uw else None}) + "\n")
        if uw is None:
            writer.close()
        else:
            await asyncio.gather(pipe(reader, uw), pipe(ur, writer))
        if log:
            log.write(json.dumps({"ev": "close", "host": host, "conn": cid, "t": time.time()}) + "\n")

    srv = await asyncio.start_server(handle, listen_ip, port, backlog=256)
    async with srv:
        await srv.serve_forever()


async def serve_http(listen_ip, port, uhost, uport, key):
    """Requests are re-framed head by head so that the credential can be added; responses are piped unchanged."""
    async def handle(reader, writer):
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(uhost, uport), 15)
        except (OSError, asyncio.TimeoutError):
            writer.close()
            return
        back = asyncio.create_task(pipe(ur, writer))
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                lines = head[:-4].decode("latin-1").split("\r\n")
                n = 0
                keep = [lines[0]]
                for l in lines[1:]:
                    k = l.split(":", 1)[0].strip().lower()
                    if k == "content-length":
                        n = int(l.split(":", 1)[1])
                    if k not in ("authorization", "host"):
                        keep.append(l)
                keep += [f"Host: {uhost}:{uport}", f"Authorization: Bearer {key}"]
                body = await reader.readexactly(n) if n else b""
                uw.write(("\r\n".join(keep) + "\r\n\r\n").encode("latin-1") + body)
                await uw.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            uw.close()
            back.cancel()
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    srv = await asyncio.start_server(handle, listen_ip, port, backlog=256)
    async with srv:
        await srv.serve_forever()


async def main():
    if sys.argv[1] == "httpforward":
        lip, lport = sys.argv[2].rsplit(":", 1)
        uh, uport = sys.argv[3].rsplit(":", 1)
        key = os.environ.pop("BACKEND_AUTH_KEY")
        await serve_http(lip, int(lport), uh, int(uport), key)
    elif sys.argv[1] == "forward":
        lip, lport = sys.argv[2].rsplit(":", 1)
        uh, uport = sys.argv[3].rsplit(":", 1)
        await serve(lip, int(lport), [uh], int(uport))
    else:
        plan = json.loads(sys.argv[2])
        os.makedirs(os.path.join(RUN_DIR, "pubgt"), exist_ok=True)
        log = open(os.path.join(RUN_DIR, "pubgt", "relay.jsonl"), "a", buffering=1)
        await asyncio.gather(*[serve(v["listen"], 443, v["upstream"], 443, host=h, log=log) for h, v in plan.items()])


if __name__ == "__main__":
    asyncio.run(main())
