# Keenetic Network Diagnostic (KND)

Инструмент диагностики сетевых сбоев на маршрутизаторах Keenetic с Entware. Собирает историю соединений, сетевые пакеты (PCAP) и системные показатели без изменения маршрутизации, аппаратного ускорения или конфигурации прокси.

Целевая платформа — Keenetic Peak KN-2710 (Linux ARM64, BusyBox ash).

## Возможности

- Наблюдение за всей сетью или выбранным IPv4-адресом.
- Сбор conntrack, Mihomo connections, таблиц маршрутизации, счётчиков интерфейсов, TCP и ресурсов маршрутизатора.
- Циклическая история и фиксация инцидентов.
- Опциональный захват PCAP на LAN и WAN.
- Веб-интерфейс и экспорт диагностического архива.

## Версии

В `main` находится начальная реализация 1.1.0-dev. Актуальная тестовая версия разрабатывается в ветке [develop](https://github.com/BrainFix/Keenetic-Network-Diagnostic/tree/develop).

- [Установка и команды актуальной тестовой версии](https://github.com/BrainFix/Keenetic-Network-Diagnostic/blob/develop/README.md)
- [Тестовые установщики ARM64](https://github.com/BrainFix/Keenetic-Network-Diagnostic/tree/test-dist)

Официального релиза пока нет.
