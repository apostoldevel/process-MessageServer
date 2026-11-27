[![en](https://img.shields.io/badge/lang-en-green.svg)](README.md)

Сервер сообщений
-

**Процесс** для **Apostol CRM**[^crm].

Описание
-

**Сервер сообщений** — фоновый процесс-модуль для фреймворка [Апостол (C++20)](https://github.com/apostoldevel/libapostol). Запускается как отдельный форкнутый процесс и доставляет исходящие сообщения из PostgreSQL-таблицы outbox на внешние сервисы (SMTP email, FCM push-уведомления, HTTP API).

Основные характеристики:

* Написан на C++20 с использованием асинхронной неблокирующей модели ввода-вывода на базе **epoll** API.
* Подключается к **PostgreSQL** через `libpq`, используя роль `apibot` (пул соединений helper).
* Аутентифицируется через OAuth2 `client_credentials` с помощью `BotSession`.
* **NOTIFY-driven**: подписывается на PostgreSQL-канал `LISTEN outbox` для немедленной обработки.
* **Polling-fallback**: каждую минуту проверяет `api.outbox('prepared')` для обнаружения пропущенных уведомлений.
* **Контроль параллелизма**: параметр `max_in_flight` ограничивает количество одновременно обрабатываемых сообщений, предотвращая перегрузку при массовых рассылках.
* **Очистка зависших сообщений**: сообщения, находящиеся в обработке дольше `message_timeout`, автоматически удаляются для освобождения слотов параллелизма.
* **Ограниченная очередь NOTIFY**: входящие уведомления ограничены `max_pending` для предотвращения неконтролируемого роста памяти.
* Использует `SmtpClient` (STARTTLS) для доставки email и `FetchClient` (с настраиваемым таймаутом) для HTTP-коннекторов (FCM, generic API).

### Архитектура

Сервер сообщений следует паттерну **ProcessModule**, введённому в apostol.v2:

```
Application
  └── ModuleProcess (generic-оболочка процесса: сигналы, EventLoop, PgPool)
        └── MessageServer (ProcessModule: только бизнес-логика)
```

Жизненный цикл процесса (обработка сигналов, crash recovery, настройка PgPool, таймер heartbeat) управляется generic-оболочкой `ModuleProcess`. `MessageServer` содержит только логику доставки сообщений.

### Как это работает

```
heartbeat (1 сек)
  └── BotSession::refresh_if_needed()
  └── если аутентифицирован:
        └── process_notify_queue()  — немедленная обработка NOTIFY
        └── если now >= next_check_ (1 мин):
              └── check_outbox()    — polling-fallback
                    └── api.authorize(session)
                    └── api.outbox('prepared') ORDER BY created
                    └── enum_messages():
                          для каждого сообщения (в пределах лимита параллелизма):
                            do_fetch(id) → api.get_service_message(id)
                              └── dispatch_message(id, data)
                                    email.agent/smtp.agent → send_smtp()
                                    api.agent/fcm.agent    → send_fcm()
                                    api.agent/*            → send_api()
        └── очистка зависших сообщений (возраст > message_timeout)

NOTIFY "outbox" → on_notify(payload):
  payload = UUID сообщения
  если !in_progress && pending < max_pending → pending_messages_.push(id)
  → обрабатывается на следующем heartbeat
```

### Агенты сообщений

| Тип агента | Код агента | Транспорт | Реализация v2 |
|------------|-----------|-----------|---------------|
| `email.agent` | `smtp.agent` | SMTP email | `SmtpClient` (STARTTLS) |
| `api.agent` | `fcm.agent` | Firebase Cloud Messaging | `FetchClient` HTTP POST |
| `api.agent` | _(другие)_ | Общий HTTP API | `FetchClient` HTTP POST |

### Машина состояний сообщения (db-platform)

```
created ──submit──► prepared ──send──► sending ──done──► submitted
                        ▲                       ──fail──► failed
                        │              repeat ◄──────────┘
                        └──────────── repeat ◄── submitted
```

Один отправитель на сообщение: канал notify `outbox` в режиме `single`
-

Когда копий приложения несколько, `NOTIFY outbox` слышит и опрашивает каждый MessageServer, и отправляет тот, кто первым прочитал сообщение, — одно сообщение могут отправить две копии. Если в модуле `notify` db-platform канал `outbox` в режиме `single` (переключается на установке, когда все копии новые), новое сообщение — не уведомление, а строка `notify.queue`, которую получает **один** MessageServer под маркером:

- строка ждёт в процессе, пока в работе `max_in_flight` сообщений; прождавшая дольше половины `lease` канала возвращается неотправленной;
- сообщение читается во всех областях сессии бота (строка области не несёт) и обрабатывается по состоянию: `prepared` → действие `send` под `notify.hold` (коммитится, только пока строка этого отправителя), и доставка начинается только после **коммита** `send` (до него ничего не уходит; не закоммиченный `send` возвращается неотправленным); `sending` — прежний держатель мог его отправить: `fail`, *исход неизвестен*, второй раз не отправляется; иное — подтверждается, отправлять нечего;
- исход — `notify.hold` (сначала блокируется строка, под её маркером), `done` или `fail` с меткой и `notify.ack` — **одна транзакция**, в области, где сообщение найдено. Отправителю, чью строку уже отдали другому, там отказ (`NT409`), записанное им откатывается: сообщение — другого отправителя;
- исход пишется до конца аренды: доставка дольше `min(message_timeout, lease − 30 с)`, считая от взятия строки (ожидание слота входит), завершается `fail`;
- опроса на этом пути нет: потерянное пробуждение повторяет `notify.sweep`. Строку, закрытую без подтверждения, доводит `on_abandon` канала (`OutboxAbandon`).

На остановке MessageServer не берёт нового, возвращает то, что ещё не передано транспорту, и ждёт доставок в полёте (`process.stop_timeout`). Не завершённая к концу ожидания бросается **без** возврата: она могла уйти, поэтому её строка возвращается по аренде, и следующий держатель находит сообщение в `sending` — *исход неизвестен*, а не второе письмо.

Режим канала MessageServer читает раз в 10 с, пока он не `single`, дальше держит подписчика; путь уведомлений остаётся для сообщений, отправленных до переключения (их отправляет копия, услышавшая уведомление). Опрос ждёт первого ответа пробы модуля `notify`, затем спрашивает режим канала в том же запросе и, когда канал `single`, ничего не находит: сообщение старого пути, пропустившее своё уведомление, после переключения им не подхватывается. Путь не включается — ошибка в журнале — при `lease` канала 30 с и короче. Нужны libapostol с `NotifySubscriber` (сборка `WITH_DB_PLATFORM`) и db-platform с `notify.hold`; без них собирается или работает только путь уведомлений. После переключения установка ставит гейт лидера процесса `module.message-server.leader` в `false`: MessageServer работает в каждой копии.

Модуль базы данных
-

MessageServer связан с модулем **`message`** платформы [db-platform](https://github.com/apostoldevel/db-platform).

Ключевые объекты базы данных:

| Объект | Назначение |
|--------|-----------|
| `db.message` | Запись сообщения: агент, профиль, адрес, тема, содержание |
| `outbox` | Под-сущность: очередь исходящих; отправляет `NOTIFY 'outbox'` при submit |
| `api.outbox(state)` | Возвращает сообщения в заданном состоянии (обычно `'prepared'`) |
| `api.get_service_message(id)` | Получает полные данные сообщения для отправки |
| `api.execute_object_action(id, action)` | Переходы состояний: `'send'`, `'done'`, `'fail'` |
| `api.set_object_label(id, label)` | Сохранить внешний ID сообщения или текст ошибки |

Конфигурация
-

В конфигурационном файле приложения (`conf/apostol.json`):

```json
{
  "module": {
    "MessageServer": {
      "enable": true,
      "heartbeat": 60000,
      "max_in_flight": 10,
      "message_timeout": 300000,
      "max_pending": 1000,
      "fetch_timeout": 30000,
      "smtp": {
        "default": {
          "host": "smtp.example.com",
          "port": 587,
          "username": "noreply@example.com",
          "password": "secret",
          "from": "My Service <noreply@example.com>"
        }
      },
      "fcm": {
        "default": {
          "uri": "https://fcm.googleapis.com/v1/projects/my-project/messages:send",
          "token": "ya29.access-token"
        },
        "keyed": {
          "service_account": "conf/fcm/service-account.json"
        }
      },
      "api": {
        "profile_name": {
          "uri": "https://api.example.com",
          "auth": "Bearer",
          "token": "api-key",
          "content_type": "application/json"
        }
      }
    }
  }
}
```

| Параметр | Тип | По умолчанию | Описание |
|----------|-----|-------------|----------|
| `enable` | bool | `false` | Включить/отключить процесс |
| `heartbeat` | int | `60000` | Интервал проверки outbox в миллисекундах |
| `max_in_flight` | int | `10` | Максимум одновременных отправок |
| `message_timeout` | int | `300000` | Таймаут зависших сообщений в миллисекундах (5 мин). Сообщения в обработке, превысившие этот возраст, удаляются для освобождения слотов параллелизма. |
| `max_pending` | int | `1000` | Максимальный размер очереди NOTIFY. Уведомления, пришедшие при заполненной очереди, отбрасываются (восстанавливаются polling-fallback). |
| `fetch_timeout` | int | `30000` | HTTP-таймаут для FCM/API запросов в миллисекундах |
| `smtp` | object | — | Профили SMTP-серверов (имя → конфигурация) |
| `fcm` | object | — | Профили FCM (имя → uri/token или service_account) |
| `api` | object | — | Профили generic API (имя → uri/auth/token) |

### Поля SMTP-профиля

| Поле | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `host` | string | `"localhost"` | Имя хоста SMTP-сервера |
| `port` | int | `587` | Порт SMTP-сервера (25=plain, 587=STARTTLS, 465=implicit TLS) |
| `username` | string | — | Имя пользователя для аутентификации |
| `password` | string | — | Пароль для аутентификации |
| `from` | string | _(username)_ | Адрес отправителя. Если не указан, используется `username`. |

### Поля FCM-профиля

| Поле | Тип | По умолчанию | Описание |
|------|-----|-------------|----------|
| `uri` | string | _(см. ниже)_ | Адрес отправки FCM HTTP v1. Если не указан: `https://fcm.googleapis.com/v1/projects/<project_id>/messages:send` с `project_id` ключа, иначе с именем профиля |
| `auth` | string | `"Bearer"` | Схема авторизации |
| `token` | string | — | Готовый access token. Не читается, если задан `service_account` |
| `service_account` | string | — | Путь (относительно prefix) к JSON-ключу сервисного аккаунта Google. Процесс подписывает ключом утверждение RS256 (scope `https://www.googleapis.com/auth/firebase.messaging`), обменивает его на `token_uri` ключа (OAuth 2.0 JWT bearer grant) и заменяет токен до истечения. Ошибка выпуска пишется в лог и повторяется с нарастающей паузой; ключ и токен в лог не пишутся. Сообщения берутся в работу, когда каждый такой профиль получил первый ответ, либо через 60 с после старта |
| `content_type` | string | `"application/json"` | Тип содержимого тела сообщения |

Сообщение для профиля с ключом, токен которого ещё не выпущен (старт, недоступность выпускающего сервера, отказ в выпуске), процесс ошибкой не завершает: оно остаётся нетронутым, в лог пишется предупреждение `FCM token of profile "<name>" not issued yet, left for later`. На пути уведомлений оно остаётся `prepared`, и следующий опрос берёт его снова. На пути `single` оно возвращается в очередь с меткой `unsent: the FCM token is not issued yet`, а дальше решают правила повтора канала: канал без повторов выдаёт его ещё раз и затем закрывает как неудачное, так что на таком канале сообщение токена не ждёт. Ключ, в выпуске по которому сервер отказывает постоянно (отозванный ключ, `invalid_grant`), тоже не завершает сообщения ошибкой: на пути уведомлений они остаются `prepared` без предела, каждый опрос читает их снова, а отказ виден только в логе (`token not issued: <reason>`) — следите за ним и замените ключ. Ответ `401` от FCM сбрасывает токен (не чаще раза в минуту), и следующий heartbeat выпускает новый. Файл ключа — вне системы контроля версий, доступен на чтение только пользователю службы.

Также необходимы:
* Строка подключения `postgres.helper` в конфигурации
* Учётные данные OAuth2 `service` в файле `conf/oauth2/default.json`

Требования к сборке: `WITH_POSTGRESQL`, `WITH_SSL` — оба должны быть включены.

Установка
-

Следуйте указаниям по сборке и установке [Апостол (C++20)](https://github.com/apostoldevel/libapostol#build-and-installation).

[^crm]: **Apostol CRM** — шаблон-проект построенный на фреймворках [A-POST-OL](https://github.com/apostoldevel/libapostol) (C++20) и [PostgreSQL Framework for Backend Development](https://github.com/apostoldevel/db-platform).
