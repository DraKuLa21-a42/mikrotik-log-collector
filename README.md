# MikroTik log collector (етапи 1–2)

Приймає syslog від MikroTik (UDP/TCP), розбирає події на поля й зберігає в
SQLite (WAL + FTS5). Приймач працює лише на стандартній бібліотеці Python 3.11+.
Веб-інтерфейс додатково потребує `fastapi` і `uvicorn` (ставляться у venv).

## Встановлення на Linux-сервері

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mtcollector
sudo mkdir -p /opt/mikrotik-collector /etc/mikrotik-collector
sudo cp -r collector /opt/mikrotik-collector/
sudo cp config.example.toml /etc/mikrotik-collector/config.toml
sudo cp deploy/mikrotik-collector.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mikrotik-collector
journalctl -u mikrotik-collector -f
```

Відредагуйте `/etc/mikrotik-collector/config.toml` (порт, `allowed_sources`,
назви пристроїв). Не забудьте відкрити порт 5514 (UDP/TCP) для роутера, напр.
`sudo ufw allow from <IP_роутера> to any port 5514`.

## Веб-інтерфейс

```bash
cd /opt/mikrotik-collector
sudo python3 -m venv venv
sudo venv/bin/pip install -r requirements.txt        # fastapi, uvicorn
sudo cp /path/to/requirements.txt .                  # якщо файлу ще немає

# створити користувача (пароль від 8 символів)
sudo -u mtcollector venv/bin/python -m collector -c /etc/mikrotik-collector/config.toml adduser dmytro

sudo cp deploy/mikrotik-collector-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mikrotik-collector-web
```

За замовчуванням інтерфейс слухає `127.0.0.1:8080`. Щоб віддавати його через
nginx під підшляхом існуючого сайту, дивіться `deploy/nginx-example.conf` і
виставте в `[web]` `base_path = "/mikrotik"` та `cookie_secure = true` (якщо HTTPS).
Відкриття напряму з `host = "0.0.0.0"` без HTTPS передає пароль відкритим
текстом — лише для довіреної LAN.

**Керування користувачами:** `adduser`, `passwd` (змінює пароль і завершує всі
сесії користувача), `deluser`, `users`.

**Можливості:** повнотекстовий пошук по повідомленню; приховування шуму за маскою/regex; фільтри за пристроєм,
категорією, подією, рівнем і періодом; клік по IP, MAC чи імені користувача
додає фільтр; клік по стовпчику графіка звужує період до цього проміжку;
режим «Стежити наживо»; розгортання рядка з усіма полями й сирим рядком;
стан фільтрів зберігається в URL, тож посилання на вибірку можна надіслати.

**Безпека:** паролі в scrypt; сесія — підписана HttpOnly SameSite=Strict
cookie, яка стає недійсною після зміни пароля; після 5 невдалих входів з
одного IP вхід блокується на 5 хвилин (невдалі спроби пишуться в журнал —
можна підключити fail2ban); суворий CSP; дані з логів потрапляють у сторінку
лише як текст.

## Виключення повідомлень при прийомі

> Це видаляє повідомлення **назавжди** ще до запису в базу. Щоб лише не бачити їх
> під час перегляду, використовуйте «Приховування» у веб-інтерфейсі (розділ нижче).

Щоб не засмічувати базу шумом, опишіть правила в `config.toml` секціями `[[exclude]]`.
Повідомлення, яке підпало під будь-яке правило, не зберігається. У межах одного
правила всі умови поєднуються через І, між правилами — АБО. Будь-яка умова може
бути списком.

| Умова | Що робить |
|---|---|
| `glob` | маска з `*` і `?` на **все** повідомлення, без урахування регістру (`*logged in from 192.168.88.*`) |
| `regex` | регулярний вираз, `re.search` по повідомленню (`(?i)` для ігнорування регістру) |
| `contains` | підрядок без урахування регістру |
| `device`, `category`, `event`, `level`, `topics`, `proto`, `username`, `mac` | маски `*` `?` по полях запису |
| `src_ip`, `dst_ip` | IP або мережа CIDR |
| `src_port`, `dst_port` | число, список або діапазон `"1000-2000"` |
| `name` | назва правила для статистики й журналу |

Текст, з яким працюють `glob`/`regex`/`contains`, — це повідомлення **без префікса з темами**
(наприклад, для firewall воно починається з `DROP input: in:ether1 ...`).
Як саме розібрався конкретний рядок, покаже `testrule`.

```bash
# перевірити рядок і побачити, яке правило його виключить
python3 -m collector -c /etc/mikrotik-collector/config.toml testrule "firewall,info forward: in:LAN ..."

# застосувати зміни без перезапуску
sudo systemctl reload mikrotik-collector

# видалити вже збережені записи, що підпадають під правила (спершу пробний запуск)
sudo -u mtcollector python3 -m collector -c /etc/mikrotik-collector/config.toml prune --dry-run
sudo -u mtcollector python3 -m collector -c /etc/mikrotik-collector/config.toml prune
```

Якщо правило написане з помилкою, приймач не стартує й напише, яке саме правило не
розпарсилось. При `reload` некоректні правила ігноруються, а діють попередні.
Раз на хвилину в журналі видно, скільки повідомлень виключено і якими правилами.

## Приховування повідомлень у веб-інтерфейсі

Кнопка **«Приховування»** над списком відкриває правила, які ховають повідомлення
лише під час перегляду. У базі вони лишаються, правило можна вимкнути чи видалити
в будь-який момент. Приклад: щодоби завантажується великий address-list, і повідомлення
про нього заважають читати решту логів.

- **Типи правил:** «Містить текст» (без урахування регістру), «Маска» (`*` будь-які
  символи, `?` один символ; порівнюється з усім повідомленням, тож зазвичай
  пишіть `*address-list*`) та регулярний вираз (Python, пошук будь-де).
- **Перевірити на поточній вибірці** показує, скільки записів збігається, і кілька
  прикладів, ще до додавання правила.
- **Приховати подібні…** у розгорнутому рядку підставляє маску з цього повідомлення
  (IP, MAC і числа замінюються на `*`); її можна відредагувати.
- Над графіком видно **«Приховано: N»**, а посилання «Показати все» тимчасово
  вимикає приховування (`nohide=1` в URL).
- Правила діють на список, графік і режим «Наживо», зберігаються окремо для кожного
  користувача, їх можна по одному вмикати/вимикати прапорцем.
- На великих базах пошук із правилами трохи повільніший: графік за 7 днів на 300 тис.
  записів збирається приблизно за секунду, сам список миттєво.

## Налаштування MikroTik (RouterOS)

```
/system logging action
add name=collector target=remote remote=<IP_сервера> remote-port=5514

/system logging
add action=collector topics=info
add action=collector topics=warning
add action=collector topics=error
add action=collector topics=critical
```

Щоб бачити події firewall, додайте `log=yes` (і за бажанням `log-prefix=DROP`)
до потрібних правил. Формат за замовчуванням і `bsd-syslog=yes` підтримуються
обидва. Для TCP: `remote-protocol=tcp` (RouterOS 7).

## Пошук з консолі

```bash
cd /opt/mikrotik-collector
python3 -m collector -c /etc/mikrotik-collector/config.toml stats
python3 -m collector -c ... search --event login_failure --since 24h
python3 -m collector -c ... search --ip 203.0.113.5 --category firewall
python3 -m collector -c ... search "signal strength" --device office-rb4011
python3 -m collector -c ... search --user admin --json
```

Фільтри: `--device --category --event --ip --user --mac --level --since --until --limit`.

## Які події розпізнаються

| category | event | поля |
|---|---|---|
| firewall | `firewall` | src/dst ip+port, proto, in/out iface, mac, chain, prefix |
| auth | `login_failure` / `login_success` / `logout` | username, src_ip, service |
| dhcp | `dhcp_assigned` / `dhcp_deassigned` / `dhcp_offer` | dst_ip, mac, server |
| wifi | `wifi_connected` / `wifi_disconnected` | mac, iface, signal |
| vpn | `vpn_login` / `vpn_logout` / `vpn_other` | username, виданий IP, зовнішній IP |
| system | `other` | усе інше зберігається як є |

Нерозпізнані повідомлення не губляться — лишаються в `message`/`raw`, а нові
парсери можна додавати в `collector/parser.py`.

## Тести

```bash
python3 tests/test_parser.py                 # без залежностей
python3 tests/test_filters.py
venv/bin/pip install httpx
venv/bin/python tests/test_web.py            # веб-API
```

## Подальші етапи
3. Дашборди (топ IP/портів, невдалі входи, DHCP, VPN/Wi‑Fi)
4. Алерти в Telegram