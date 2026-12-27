# -*- coding: utf-8 -*-
"""
main.py — точка входа единого приложения АС «Black Hole» (ЛАБ. 3–6).
Запуск:  python main.py   (требуется Python 3.8+, только стандартная библиотека).
Создаёт каталог данных (signatures.db, rules.json, scenarios.json, network_rules.json,
resheto.db, карантин), службу и графический интерфейс.
"""
import os, queue, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gui import App
from service_core import ServiceCore

def main():
    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
    ui = queue.Queue()                      # канал сообщений служба → GUI (аналог IPC)
    service = ServiceCore(ui, data_dir)
    app = App(service)
    try: app.mainloop()
    finally: service.shutdown()

if __name__ == '__main__':
    main()
