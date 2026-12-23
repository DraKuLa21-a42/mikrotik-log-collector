# MikroTik log collector

Збирає логи MikroTik (RouterOS) по syslog, розбирає події на поля, зберігає в
SQLite і показує у веб-інтерфейсі з пошуком, фільтрами та графіком подій.

- Приймач syslog (UDP і TCP) із розбором firewall, входів, DHCP, Wi‑Fi та VPN/PPP.
- Повнотекстовий пошук (SQLite FTS5) і фільтри за пристроєм, категорією, подією, IP, MAC, користувачем.
- Веб-інтерфейс з логіном/паролем, графіком, режимом «наживо» та правилами приховування шуму.
- Підтримка кількох роутерів: кожен запис має поле `device`.
- Одна залежність для веб-частини (FastAPI + uvicorn), приймач працює на стандартній бібліотеці Python.

Складається з двох служб: `mikrotik-collector` (приймач) і `mikrotik-collector-web`
(веб-інтерфейс). Обидві читають одну базу SQLite.

## Вимоги

- Linux із systemd, Python **3.11 або новіший** (потрібен `tomllib`).
  На AlmaLinux/RHEL 9 системний `python3` — це 3.9, тож встановіть новіший:
  `sudo dnf install python3.12` і далі використовуйте `python3.12` замість `python3`.
- MikroTik із RouterOS 6 або 7.

## Встановлення

Команди виконуються з каталогу з клонованим репозиторієм.

```bash
# 1. Користувач і каталоги
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mtcollector
sudo mkdir -p /opt/mikrotik-collector /etc/mikrotik-collector

# 2. Код і віртуальне середовище
sudo cp -r collector requirements.txt /opt/mikrotik-collector/
sudo python3 -m venv /opt/mikrotik-collector/venv
sudo /opt/mikrotik-collector/venv/bin/pip install -r /opt/mikrotik-collector/requirements.txt

# 3. Конфіг (порт, allowed_sources, назви пристроїв)
sudo cp config.example.toml /etc/mikrotik-collector/config.toml
sudo nano /etc/mikrotik-collector/config.toml

# 4. Служби
sudo cp deploy/mikrotik-collector.service deploy/mikrotik-collector-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mikrotik-collector mikrotik-collector-web
journalctl -u mikrotik-collector -f
```

Відкрийте порт 5514 (UDP і TCP) лише для роутера:

```bash
# ufw
sudo ufw allow from <IP_роутера> to any port 5514 proto udp
# firewalld (AlmaLinux/RHEL)
sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<IP_роутера>" port port="5514" protocol="udp" accept'
sudo firewall-cmd --reload
```

Для команд керування нижче зручно задати скорочення (воно запускає CLI від імені
користувача служби, тож файл бази лишається з правильним власником):

```bash
alias mtc='sudo -u mtcollector env PYTHONPATH=/opt/mikrotik-collector /opt/mikrotik-collector/venv/bin/python -m collector -c /etc/mikrotik-collector/config.toml'
```

Створіть користувача веб-інтерфейсу (пароль від 8 символів):

```bash
mtc adduser admin
```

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
до потрібних правил. Підтримуються і формат за замовчуванням, і `bsd-syslog=yes`.
Для TCP: `remote-protocol=tcp` (RouterOS 7).

## Перевірка, що все працює

```bash
# тестове повідомлення (можна й з іншої машини, підставивши IP сервера)
echo "system,info test message" > /dev/udp/127.0.0.1/5514

mtc search "test message"      # має знайтися
mtc stats                      # кількість записів за категоріями та пристроями
```

Далі відкрийте веб-інтерфейс (за замовчуванням `http://127.0.0.1:8080`, див. розділ
про nginx) і увійдіть створеним користувачем.

## Конфігурація

Файл `/etc/mikrotik-collector/config.toml`. Усі ключі необов'язкові, нижче значення за замовчуванням.

| Секція | Ключ | За замовчуванням | Опис |
|---|---|---|---|
| `[server]` | `listen_host` | `0.0.0.0` | адреса, на якій слухає приймач |
| | `udp_port` | `5514` | порт UDP |
| | `tcp_port` | `5514` | порт TCP, `0` вимикає |
| | `allowed_sources` | `[]` | приймати лише з цих IP (порожньо = з усіх) |
| | `queue_size` | `100000` | розмір черги перед записом у базу |
| | `batch_size` | `500` | розмір пакета запису |
| | `flush_interval` | `0.5` | максимальна затримка запису, секунди |
| | `log_level` | `INFO` | рівень журналу служб |
| `[storage]` | `db_path` | `/var/lib/mikrotik-collector/logs.db` | файл бази |
| | `retention_days` | `30` | скільки днів зберігати, `0` = без обмеження |
| | `use_device_timestamp` | `false` | `false` = час отримання на сервері (надійніше за годинник роутера) |
| `[devices]` | `"<IP>" = "<назва>"` | | зрозумілі назви пристроїв за IP відправника |
| `[web]` | `host` | `127.0.0.1` | адреса веб-інтерфейсу |
| | `port` | `8080` | порт веб-інтерфейсу |
| | `base_path` | `""` | префікс, якщо інтерфейс стоїть під підшляхом (напр. `/mikrotik`) |
| | `session_hours` | `12` | тривалість сесії |
| | `cookie_secure` | `false` | `true`, якщо доступ лише через HTTPS |
| | `forwarded_allow_ips` | `127.0.0.1` | довірений reverse proxy для `X-Forwarded-For` |
| `[[exclude]]` | | | правила виключення при прийомі, див. нижче |

## Веб-інтерфейс

За замовчуванням слухає `127.0.0.1:8080`. Щоб віддавати його через nginx під підшляхом
існуючого сайту, дивіться `deploy/nginx-example.conf` і виставте в `[web]`
`base_path = "/mikrotik"` та `cookie_secure = true` (для HTTPS).
Відкриття напряму з `host = "0.0.0.0"` без HTTPS передає пароль відкритим текстом,
тож робіть так лише в довіреній локальній мережі.

**Керування користувачами:** `mtc adduser`, `mtc passwd` (змінює пароль і завершує
всі сесії користувача), `mtc deluser`, `mtc users`.

**Можливості**
- повнотекстовий пошук по повідомленню;
- фільтри за пристроєм, категорією, подією, рівнем і періодом;
- клік по IP, MAC чи імені користувача додає фільтр;
- клік по стовпчику графіка звужує період до цього проміжку;
- режим «Стежити наживо», розгортання рядка з усіма полями й сирим рядком;
- приховування шуму за маскою або regex;
- стан фільтрів зберігається в URL, тож посилання на вибірку можна надіслати.

**Безпека:** паролі зберігаються через scrypt; сесія — підписана HttpOnly
SameSite=Strict cookie, яка стає недійсною після зміни пароля; після 5 невдалих
входів з одного IP вхід блокується на 5 хвилин; невдалі спроби пишуться в журнал
(можна підключити fail2ban); суворий CSP; дані з логів потрапляють у сторінку лише як текст.

## Приховування повідомлень у веб-інтерфейсі

Кнопка **«Приховування»** над списком відкриває правила, які ховають повідомлення
лише під час перегляду. У базі вони лишаються, правило можна вимкнути чи видалити
в будь-який момент. Приклад: щодоби завантажується великий address-list, і повідомлення
про нього заважають читати решту логів.

- **Типи правил:** «Містить текст» (без урахування регістру), «Маска» (`*` — будь-які
  символи, `?` — один символ; порівнюється з усім повідомленням, тож зазвичай
  пишіть `*address-list*`) та регулярний вираз (Python, пошук будь-де).
- **Перевірити на поточній вибірці** показує, скільки записів збігається, і кілька
  прикладів ще до додавання правила.
- **Приховати подібні…** у розгорнутому рядку підставляє маску з цього повідомлення
  (IP, MAC і числа замінюються на `*`); її можна відредагувати.
- Над графіком видно **«Приховано: N»**, а посилання «Показати все» тимчасово
  вимикає приховування (`nohide=1` в URL).
- Правила діють на список, графік і режим «Наживо», зберігаються окремо для кожного
  користувача, їх можна по одному вмикати й вимикати прапорцем.
- Список показується одразу. Графік із правилами приховування читає тексти
  повідомлень за період, тому на великій базі та холодному диску з'являється з
  невеликою затримкою.

## Виключення повідомлень при прийомі

> Це видаляє повідомлення **назавжди** ще до запису в базу. Щоб лише не бачити їх
> під час перегляду, використовуйте «Приховування» у веб-інтерфейсі (розділ вище).

Щоб не засмічувати базу шумом, опишіть правила в `config.toml` секціями `[[exclude]]`.
Повідомлення, яке підпало під будь-яке правило, не зберігається. У межах одного
правила всі умови поєднуються через І, між правилами — через АБО. Будь-яка умова
може бути списком.

| Умова | Що робить |
|---|---|
| `glob` | маска з `*` і `?` на **все** повідомлення, без урахування регістру (`*logged in from 192.168.88.*`) |
| `regex` | регулярний вираз, `re.search` по повідомленню (`(?i)` для ігнорування регістру) |
| `contains` | підрядок без урахування регістру |
| `device`, `category`, `event`, `level`, `topics`, `proto`, `username`, `mac` | маски `*` `?` по полях запису |
| `src_ip`, `dst_ip` | IP або мережа CIDR |
| `src_port`, `dst_port` | число, список або діапазон `"1000-2000"` |
| `name` | назва правила для статистики й журналу |

Приклад:

```toml
[[exclude]]
name = "dns та ntp з локалки"
category = "firewall"
dst_port = [53, 123]
src_ip = "192.168.88.0/24"
```

Текст, з яким працюють `glob`/`regex`/`contains`, — це повідомлення **без префікса з темами**
(наприклад, для firewall воно починається з `DROP input: in:ether1 ...`).
Як саме розібрався конкретний рядок, покаже `testrule`.

```bash
# перевірити рядок і побачити, яке правило його виключить
mtc testrule "firewall,info forward: in:LAN ..."

# застосувати зміни без перезапуску
sudo systemctl reload mikrotik-collector

# видалити вже збережені записи, що підпадають під правила (спершу пробний запуск)
mtc prune --dry-run
mtc prune
```

Якщо правило написане з помилкою, приймач не стартує й напише, яке саме правило не
розпарсилось. При `reload` некоректні правила ігноруються, а діють попередні.
Раз на хвилину в журналі видно, скільки повідомлень виключено і якими правилами.

## Пошук з консолі

```bash
mtc stats
mtc search --event login_failure --since 24h
mtc search --ip 203.0.113.5 --category firewall
mtc search "signal strength" --device office-rb4011
mtc search --user admin --json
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

Нерозпізнані повідомлення не губляться: вони лишаються в `message`/`raw`, а нові
парсери можна додавати в `collector/parser.py`.

## Обслуговування

**Зберігання.** Записи старші за `retention_days` видаляються автоматично раз на
годину. Негайно: `mtc purge`.

**Оновлення.**

```bash
git pull
sudo cp -r collector requirements.txt /opt/mikrotik-collector/
sudo /opt/mikrotik-collector/venv/bin/pip install -r /opt/mikrotik-collector/requirements.txt
sudo systemctl restart mikrotik-collector mikrotik-collector-web
```

Перезапускайте обидві служби: код бази використовують і приймач, і веб. Схема бази
оновлюється автоматично при старті, нові індекси на великій базі можуть будуватися
кілька секунд. Після змін лише в `collector/web/static` перезапуск не потрібен,
достатньо Ctrl+F5 у браузері.

**Очищення історії.** Не видаляйте файл `logs.db`: у ньому лежать також користувачі
веб-інтерфейсу та правила приховування. Очищайте лише таблицю записів:

```bash
sudo systemctl stop mikrotik-collector mikrotik-collector-web
sudo -u mtcollector /opt/mikrotik-collector/venv/bin/python - <<'EOF'
import sqlite3
c = sqlite3.connect("/var/lib/mikrotik-collector/logs.db")
c.execute("DELETE FROM logs")      # на великій базі може тривати хвилину
c.commit()
c.execute("VACUUM")                # повертає місце файловій системі
EOF
sudo systemctl start mikrotik-collector mikrotik-collector-web
```

**Резервна копія.** Копія містить хеші паролів користувачів, зберігайте її відповідно.

```bash
sudo -u mtcollector /opt/mikrotik-collector/venv/bin/python - <<'EOF'
import sqlite3
src = sqlite3.connect("/var/lib/mikrotik-collector/logs.db")
dst = sqlite3.connect("/var/lib/mikrotik-collector/logs-backup.db")
src.backup(dst)
EOF
```

## Діагностика

**Події не приходять**
1. `journalctl -u mikrotik-collector -n 50`: раз на хвилину там рядок «отримано=… відкинуто(черга)=… відхилено(IP)=…».
   Зростання «відхилено(IP)» означає, що IP роутера немає в `allowed_sources`.
2. `ss -lunp | grep 5514` показує, чи слухає приймач.
3. `sudo tcpdump -ni any udp port 5514` показує, чи доходять пакети до сервера. Якщо ні, перевірте фаєрвол.
4. На роутері: `/system logging action print` і `/system logging print`, а також `/log print`, чи є події.
5. Надішліть тестове повідомлення (розділ «Перевірка»).

**Немає подій firewall.** На потрібних правилах має бути `log=yes`, а в `/system logging` — тема `firewall`.

**Веб-інтерфейс не відкривається чи дає 404 на `/api/…`.** `systemctl status mikrotik-collector-web`,
`curl -i http://127.0.0.1:8080/`. 404 на `/api/…` майже завжди означає, що після оновлення
служба не перезапущена й працює старий код. Під підшляхом перевірте збіг `base_path`
і `location` у nginx.

**Не вдається увійти.** Після 5 невдалих спроб вхід з цього IP блокується на 5 хвилин.
Пароль можна змінити: `mtc passwd <логін>`.

## Обмеження

- Syslog по UDP не має автентифікації та шифрування. Використовуйте його лише в довіреній
  мережі чи через VPN, обмежте джерела через `allowed_sources` і фаєрвол.
- Під великим навантаженням UDP може втрачати пакети, а при переповненні черги записи
  відкидаються (лічильник «відкинуто(черга)» у журналі).
- Одна база SQLite на одному сервері: без реплікації та кластеризації.

## Тести

```bash
python3 tests/test_parser.py                 # без залежностей
python3 tests/test_filters.py
venv/bin/pip install httpx
venv/bin/python tests/test_web.py            # веб-API
```