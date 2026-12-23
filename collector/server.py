"""Асинхронний приймач syslog (UDP + TCP) з пакетним записом у SQLite."""
from __future__ import annotations

import asyncio
import logging
import time
from concurrent.futures import ThreadPoolExecutor

from .config import Config, load_config
from .filters import ExcludeRules
from .db import Storage
from .parser import parse_syslog

log = logging.getLogger("collector")


class Collector:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.storage = Storage(cfg.db_path)
        self.queue: asyncio.Queue[dict] = asyncio.Queue(cfg.queue_size)
        self.pool = ThreadPoolExecutor(max_workers=1)   # єдиний письменник БД
        self.received = self.dropped = self.rejected = 0
        self.rules = ExcludeRules(cfg.exclude)
        self.excluded: dict[str, int] = {}
        self._allowed = set(cfg.allowed_sources)

    # ---- вхідні повідомлення ----
    def handle(self, data: bytes, source_ip: str) -> None:
        if self._allowed and source_ip not in self._allowed:
            self.rejected += 1
            return
        text = data.decode("utf-8", errors="replace").strip("\x00\r\n ")
        if not text:
            return
        rec = parse_syslog(text, time.time(), self.cfg.use_device_timestamp)
        rec["source_ip"] = source_ip
        rec["device"] = (self.cfg.devices.get(source_ip)
                         or rec.get("hostname") or source_ip)
        rule = self.rules.match(rec)
        if rule:
            self.excluded[rule.name] = self.excluded.get(rule.name, 0) + 1
            return
        try:
            self.queue.put_nowait(rec)
            self.received += 1
        except asyncio.QueueFull:
            self.dropped += 1

    def reload_rules(self) -> None:
        """Перечитує [[exclude]] з config.toml (сигнал SIGHUP / systemctl reload)."""
        if not self.cfg.config_path:
            return
        try:
            new = ExcludeRules(load_config(self.cfg.config_path).exclude)
        except Exception as e:
            log.error("Не вдалося перечитати правила, лишаю старі: %s", e)
            return
        self.rules = new
        log.info("Правила виключення перечитано: %d", len(new))

    # ---- транспорти ----
    class _UDP(asyncio.DatagramProtocol):
        def __init__(self, owner: "Collector"):
            self.owner = owner

        def datagram_received(self, data: bytes, addr) -> None:
            # один датаграм може містити кілька рядків
            for line in data.split(b"\n"):
                if line.strip():
                    self.owner.handle(line, addr[0])

    async def _tcp_client(self, reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else "unknown"
        try:
            while line := await reader.readline():
                self.handle(line, ip)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    # ---- фонові задачі ----
    async def _writer(self) -> None:
        loop = asyncio.get_running_loop()
        cfg = self.cfg
        while True:
            batch = [await self.queue.get()]
            deadline = loop.time() + cfg.flush_interval
            while len(batch) < cfg.batch_size:
                timeout = deadline - loop.time()
                if timeout <= 0:
                    break
                try:
                    batch.append(await asyncio.wait_for(self.queue.get(), timeout))
                except asyncio.TimeoutError:
                    break
            try:
                await loop.run_in_executor(self.pool, self.storage.insert_many, batch)
            except Exception:
                log.exception("Помилка запису %d записів у БД", len(batch))

    async def _janitor(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            if self.cfg.retention_days > 0:
                try:
                    n = await loop.run_in_executor(
                        self.pool, self.storage.purge, self.cfg.retention_days)
                    if n:
                        log.info("Ретеншн: видалено %d старих записів", n)
                except Exception:
                    log.exception("Помилка чистки")
            await asyncio.sleep(3600)

    async def _reporter(self) -> None:
        while True:
            await asyncio.sleep(60)
            log.info("отримано=%d відкинуто(черга)=%d відхилено(IP)=%d у черзі=%d виключено=%d",
                     self.received, self.dropped, self.rejected, self.queue.qsize(),
                     sum(self.excluded.values()))
            if self.excluded:
                top = sorted(self.excluded.items(), key=lambda kv: -kv[1])[:5]
                log.info("виключено за правилами: %s", ", ".join(f"{k}={v}" for k, v in top))

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        cfg = self.cfg
        transport, _ = await loop.create_datagram_endpoint(
            lambda: self._UDP(self), local_addr=(cfg.listen_host, cfg.udp_port))
        log.info("UDP слухає на %s:%d", cfg.listen_host, cfg.udp_port)
        tcp = None
        if cfg.tcp_port:
            tcp = await asyncio.start_server(self._tcp_client, cfg.listen_host,
                                             cfg.tcp_port)
            log.info("TCP слухає на %s:%d", cfg.listen_host, cfg.tcp_port)
        tasks = [asyncio.create_task(c) for c in
                 (self._writer(), self._janitor(), self._reporter())]
        try:
            await asyncio.gather(*tasks)
        finally:
            for t in tasks:
                t.cancel()
            transport.close()
            if tcp:
                tcp.close()
            # дописати залишок черги
            rest = []
            while not self.queue.empty():
                rest.append(self.queue.get_nowait())
            if rest:
                self.storage.insert_many(rest)
            self.storage.close()