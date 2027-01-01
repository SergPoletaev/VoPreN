# VoPreN 1.0.2 Stable

Независимый VPN-клиент Windows x64 на базе AmneziaVPN 5.1.1.10. Не является официальным продуктом Amnezia.

## Что нового
- Исправление восстановления VLESS/Xray после гибридного выключения Windows (Fast Startup), включая воспроизведённую ошибку 101. Владелец подтвердил на **1.0.2 Test**: включил Fast Startup, выключил компьютер, включил и подключил VPN с первой попытки.
- Изолированный TUN каждого сеанса, проверка готовности IPv4 по LUID, безопасная обработка запоздалых IPC-событий.
- IPv6-маршруты обслуживаются синхронно через Windows IP Helper API: повторное создание совместимых записей не требуется, чужие записи не удаляются.
- Очистка собственных ресурсов сеанса и безопасная диагностика Application / VoPreN, событие 101 (этап, код, длительность; без конфигурации и секретов).
- Сохранены функции 1.0.0 Stable, включая AWG/WireGuard, обычный VLESS/Xray и штатные ограничения доменной маршрутизации.

## Установка
Чистая установка Windows x64. Экспортируйте настройки, отключите VPN, штатно удалите предыдущую версию, установите новую и импортируйте настройки. Сверьте SHA-256. Установщик без цифровой подписи; возможны предупреждения SmartScreen. Автообновление и автоматический откат не включены. Опубликованный v1.0.0 остаётся доступным.

Динамические домены/wildcards VLESS/Xray на Windows намеренно отключены; обычное подключение поддерживается. Доменный движок не поддерживает IPv6-назначения и удалённый ICMP/ping. Зашифрованный DNS может мешать сопоставлению доменов. Привязка приложений осуществляется по пути EXE. Изменения не требуют выключения Fast Startup. Совпадающие маршруты неизвестного происхождения используются без присвоения владения; произвольные посторонние процессы и драйверы не перезапускаются.

## Verification / Проверки
Стабильная сборка содержит тот же сетевой код, что принятая 1.0.2 Test; изменены маркировка, упаковка и документация. Реальное пользовательское испытание выполнено на Test, не на заново маркированном Stable EXE. Прилагаются результаты CI для точного Stable EXE; Premium на реальном сервере и реальное гибридное выключение CI не имитирует. Предыдущий независимый тестовый прогон 53080949097 завершил функциональные проверки успешно, но итог CI отменён на служебном post-run; это не скрывается.

## English
Fixes Windows Fast Startup recovery for VLESS/Xray, including TUN lifetime/readiness, idempotent IPv6 route management and session-scoped cleanup. The owner confirmed the prior 1.0.2 Test build connects on the first attempt after shutdown/power-on with Fast Startup enabled. Existing Stable features/limitations remain unchanged. Unsigned clean Windows x64 installation only. No automatic updates or rollback. Exact stable installer verification evidence and SHA-256 are attached. GPL-3.0; original upstream base pinned in manifest.json and complete integration patch supplied.

## License / Лицензия
GNU General Public License v3.0 (GPL-3.0).
