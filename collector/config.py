"""Завантаження конфігурації з TOML (потрібен Python 3.11+)."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Config:
    listen_host: str = "0.0.0.0"
    udp_port: int = 5514
    tcp_port: int = 5514          # 0 = вимкнути TCP
    db_path: str = "/var/lib/mikrotik-collector/logs.db"
    retention_days: int = 30      # 0 = не чистити
    use_device_timestamp: bool = False  # False = час отримання на сервері
    # Якщо не порожньо — приймаємо лише з цих IP
    allowed_sources: list[str] = field(default_factory=list)
    # IP відправника -> назва пристрою
    devices: dict[str, str] = field(default_factory=dict)
    queue_size: int = 100_000
    batch_size: int = 500
    flush_interval: float = 0.5
    log_level: str = "INFO"
    config_path: str | None = None     # звідки завантажено (для перечитування за SIGHUP)
    exclude: list[dict] = field(default_factory=list)   # правила [[exclude]]
    # веб-інтерфейс
    web_host: str = "127.0.0.1"
    web_port: int = 8080
    base_path: str = ""                # напр. "/mikrotik", якщо за nginx під підшляхом
    session_hours: int = 12
    cookie_secure: bool = False        # true, якщо за HTTPS (reverse proxy)
    forwarded_allow_ips: str = "127.0.0.1"  # довірений проксі для X-Forwarded-For


def load_config(path: str | None) -> Config:
    cfg = Config()
    if not path:
        return cfg
    cfg.config_path = path
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    srv = data.get("server", {})
    sto = data.get("storage", {})
    for key in ("listen_host", "udp_port", "tcp_port", "allowed_sources",
                "queue_size", "batch_size", "flush_interval", "log_level"):
        if key in srv:
            setattr(cfg, key, srv[key])
    for key in ("db_path", "retention_days", "use_device_timestamp"):
        if key in sto:
            setattr(cfg, key, sto[key])
    web = data.get("web", {})
    for key in ("host", "port"):
        if key in web:
            setattr(cfg, f"web_{key}", web[key])
    for key in ("base_path", "session_hours", "cookie_secure", "forwarded_allow_ips"):
        if key in web:
            setattr(cfg, key, web[key])
    cfg.base_path = "/" + cfg.base_path.strip("/") if cfg.base_path.strip("/") else ""
    cfg.devices = dict(data.get("devices", {}))
    cfg.exclude = list(data.get("exclude", []))
    return cfg