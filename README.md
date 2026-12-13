# server-safe

Защита и обслуживание нового Debian/Ubuntu-сервера (в том числе VPS). Один файл, повторный запуск безопасен.

## Быстрый старт

```bash
git clone https://github.com/vladisandr32/Server-safe.bash && cd Server-safe.bash
cp server-safe.defaults.example server-safe.defaults    # свои значения по умолчанию
sudo bash server-safe.sh --dry-run                      # посмотреть, что изменится (diff)
sudo bash server-safe.sh                                # мастер настройки
```

Без вопросов (cloud-init, автоматизация):

```bash
sudo bash server-safe.sh -y --user rena --github-user vladisandr32 --port 41488 --allow-ports 443/tcp,443/udp
```

Запускай скачанным файлом, не через `curl | bash`: скрипту нужен терминал для подтверждений.

## Что делает

- Определяет, что уже настроено (ufw, fail2ban, sshd, sysctl, Docker, cloud-init, чужие фаерволы) и не ломает это.
- Пользователь с sudo, SSH-ключи (аргумент, файл, GitHub, ключи root, вставка вручную), вход только по ключам, root закрыт.
- SSH через drop-in `00-server-safe.conf`: он побеждает `50-cloud-init.conf` и другие, после применения проверяется эффективный конфиг (`sshd -T`).
- Firewall (ufw) настраивается до смены порта; порты уже работающих сервисов не закрываются.
- fail2ban через journal, с учётом `sshd-session` (OpenSSH 9.8+), белый список вашего IP, recidive.
- BBR, форвардинг (с `accept_ra=2` для IPv6), sysctl-харденинг, автообновления, swap, часовой пояс, hostname, лимит journald.
- Telegram-уведомления о входе по SSH (токен в `/etc/server-safe/telegram.env`, права 600).
- Периодическая проверка (`--check-schedule daily`): раз в сутки тихий аудит, в Telegram приходит только список новых проблем, а когда всё починено — «✅». Без спама: одинаковый набор проблем повторно не шлётся.

## Безопасность смены SSH

Старый порт остаётся открытым, пока вход по новому не подтверждён. Если не подтвердить, через 10 минут (интерактивно) SSH откатится сам.
В режиме `-y` по умолчанию подтверждения нет; для страховки добавь `--confirm-timeout 5` и потом выполни `sudo server-safe confirm`.

## Команды после установки

| Команда | Что делает |
|---|---|
| `sudo server-safe audit` | аудит: что настроено, что торчит наружу, есть ли обновления/перезагрузка |
| `sudo server-safe add-key --user U --github-user L` | добавить ключ |
| `sudo server-safe allow 8443/tcp` / `deny 8443/tcp` | открыть/закрыть порт |
| `sudo server-safe unban 1.2.3.4` | снять бан fail2ban |
| `sudo server-safe tg-test` | проверить Telegram |
| `sudo server-safe check [--notify]` | тихий аудит; с `--notify` шлёт в Telegram, только если набор проблем изменился (и раз в неделю как напоминание) |
| `sudo server-safe schedule on daily` / `off` / `status` | периодическая проверка systemd-таймером (`daily`, `weekly` или `HH:MM`) |
| `sudo server-safe confirm` / `rollback-ssh` | подтвердить/откатить изменения SSH |
| `sudo server-safe uninstall` | убрать всё, что поставил скрипт (из бэкапов) |

Бэкапы: `/var/backups/server-safe/`, лог: `/var/log/server-safe.log`, сохранённые настройки: `/etc/server-safe/server-safe.conf`.

## Приоритет значений

флаги > переменные `SS_<ИМЯ>` (например `SS_NEW_USER`) > сохранённый конфиг > `server-safe.defaults` / `/etc/server-safe/defaults.conf` > встроенные.

## Особенности VPS

- Перед apt скрипт ждёт `cloud-init` и блокировку dpkg.
- В контейнерах (LXC/OpenVZ) sysctl, BBR и swap пропускаются с предупреждением.
- Внешний firewall/security group провайдера скрипт не видит: открой там SSH-порт сам.
- Docker обходит ufw для опубликованных портов: биндь их на `127.0.0.1` или используй `ufw-docker`.
- Если найден firewalld, netfilter-persistent (Oracle Cloud и др.) или чужие правила iptables, ufw не трогается, а порт SSH не меняется.
