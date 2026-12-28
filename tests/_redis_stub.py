"""
A small Redis for tests: strings, hashes and lists.

``RedisStub`` holds the data and answers commands. Two ways to reach it:

* ``PlainClient(stub)``: a stand-in for ``redis.asyncio.Redis`` with the few
  methods the reputation store uses. It needs no package.
* ``stub.serve()``: a real socket server, so the real ``redis`` client can be
  used where that package is installed.

Every command gives other tasks a chance to run, as a network would.
"""

import asyncio


class RedisStub:
    def __init__(self):
        self.data = {}
        self.down = False

    # -- the commands ------------------------------------------------------

    def run(self, *args):
        name = args[0].upper().decode()
        return getattr(self, "_" + name.lower())(*args[1:])

    def _ping(self):
        return "PONG"

    def _client(self, *args):
        return "OK"

    def _get(self, key):
        return self.data.get(key)

    def _set(self, key, value):
        self.data[key] = value
        return "OK"

    def _hset(self, key, *pairs):
        table = self.data.setdefault(key, {})
        new = [field for field in pairs[::2] if field not in table]
        table.update(zip(pairs[::2], pairs[1::2]))
        return len(new)

    def _hincrby(self, key, field, amount):
        table = self.data.setdefault(key, {})
        table[field] = str(int(table.get(field, b"0")) + int(amount)).encode()
        return int(table[field])

    def _hgetall(self, key):
        return dict(self.data.get(key, {}))

    def _lpush(self, key, *values):
        items = self.data.setdefault(key, [])
        for value in values:
            items.insert(0, value)
        return len(items)

    def _ltrim(self, key, start, stop):
        self.data[key] = self.data.get(key, [])[int(start) : int(stop) + 1]
        return "OK"

    def _lrange(self, key, start, stop):
        stop = int(stop)
        items = self.data.get(key, [])
        return items[int(start) : None if stop == -1 else stop + 1]

    # -- a socket server for the real client -------------------------------

    async def serve(self):
        server = await asyncio.start_server(self._talk, "127.0.0.1", 0)
        return server, server.sockets[0].getsockname()[1]

    async def _talk(self, reader, writer):
        try:
            while True:
                line = await reader.readline()
                if not line:
                    return
                args = []
                for _ in range(int(line[1:])):
                    size = int((await reader.readline())[1:])
                    args.append((await reader.readexactly(size + 2))[:-2])
                if self.down:
                    return
                writer.write(_encode(self.run(*args)))
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            return
        finally:
            writer.close()


def _encode(answer):
    if answer is None:
        return b"$-1\r\n"
    if isinstance(answer, str):
        return b"+%s\r\n" % answer.encode()
    if isinstance(answer, int):
        return b":%d\r\n" % answer
    if isinstance(answer, bytes):
        return b"$%d\r\n%s\r\n" % (len(answer), answer)
    if isinstance(answer, dict):
        answer = [part for pair in answer.items() for part in pair]
    return b"*%d\r\n" % len(answer) + b"".join(_encode(part) for part in answer)


def _bytes(value):
    return value if isinstance(value, bytes) else str(value).encode()


class PlainClient:
    """The methods of ``redis.asyncio.Redis`` the reputation store calls."""

    def __init__(self, stub, decode_responses=False):
        self.stub = stub
        self.text = decode_responses

    def _read(self, answer):
        if isinstance(answer, bytes):
            return answer.decode() if self.text else answer
        if isinstance(answer, dict):
            return {self._read(k): self._read(v) for k, v in answer.items()}
        if isinstance(answer, list):
            return [self._read(item) for item in answer]
        return answer

    async def _ask(self, *args):
        await asyncio.sleep(0)
        if self.stub.down:
            raise ConnectionError("Redis is away")
        answer = self.stub.run(*map(_bytes, args))
        await asyncio.sleep(0)
        return self._read(answer)

    async def get(self, key):
        return await self._ask("GET", key)

    async def set(self, key, value):
        return await self._ask("SET", key, value)

    async def lpush(self, key, *values):
        return await self._ask("LPUSH", key, *values)

    async def ltrim(self, key, start, stop):
        return await self._ask("LTRIM", key, start, stop)

    async def lrange(self, key, start, stop):
        return await self._ask("LRANGE", key, start, stop)

    async def hset(self, key, field=None, value=None, mapping=None):
        pairs = [] if field is None else [field, value]
        for pair in (mapping or {}).items():
            pairs.extend(pair)
        return await self._ask("HSET", key, *pairs)

    async def hincrby(self, key, field, amount=1):
        return await self._ask("HINCRBY", key, field, amount)

    async def hgetall(self, key):
        return await self._ask("HGETALL", key)

    async def close(self):
        pass
